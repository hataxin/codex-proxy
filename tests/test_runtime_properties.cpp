#include "Loopback.hpp"
#include "Property.hpp"
#include "core/RuntimeState.hpp"
#include "intercept/CommandLineAugment.hpp"
#include "launcher/CodexProxyCliLogic.hpp"
#include "launcher/CodexNativeHookLogic.hpp"
#include "transport/VirtualIpPool.hpp"
#include <set>
#include <thread>

using namespace codex_proxy;
using namespace property;
using Json = nlohmann::json;

namespace {
void Addresses() {
    for (trial = 0; trial < 256; ++trial) {
        const auto text = std::to_string(trial) + ".0.1." + std::to_string(Pick(256));
        const std::string mapped = "::ffff:" + text;
        const bool local = trial == 127;
        CHECK(net::IsLoopbackHostname(text + ".") == local);
        CHECK(net::IsLoopbackHostname(" [" + mapped + "] ") == local);
        CHECK(!net::IsLoopbackHostname(text + ".example"));
        CHECK(!net::IsLoopbackHostname(text + std::string("\0x", 2)));
        sockaddr_in6 a{};
        a.sin6_family = AF_INET6;
        CHECK(inet_pton(AF_INET6, mapped.c_str(), &a.sin6_addr) == 1);
        CHECK(net::IsV4MappedV6(a));
        auto sa = reinterpret_cast<sockaddr*>(&a);
        for (int n = -1; n <= int(sizeof(a)); ++n)
            CHECK(net::IsLoopbackEndpoint(sa, n) == (local && n == sizeof(a)));
        a.sin6_addr.u.Byte[Pick(10)] = 1;
        CHECK(!net::IsV4MappedV6(a) && !Ipv4NetworkOrder(sa));
    }
    for (int type : {SOCK_STREAM, SOCK_DGRAM}) {
        loopback::Socket sock(socket(AF_INET6, type, 0));
        int error = -1;
        auto status = net::EnableDualStackIfV6(sock, AF_INET6, &error);
        CHECK(status != net::DualStackStatus::Failed && !error);
        CHECK(net::EnableDualStackIfV6(sock, AF_INET6) == net::DualStackStatus::AlreadyDualStack);
        CHECK(net::EnableDualStackIfV6(sock, AF_INET) == net::DualStackStatus::NotApplicable);
    }
    auto& pool = VirtualIpPool::Instance();
    for (trial = 0; trial < 2000; ++trial) {
        const auto host = 0xC6120000u + Pick(0x40000u) - 0x10000u;
        CHECK(pool.Contains(htonl(host)) == (host >= 0xC6120000u && host < 0xC6140000u));
    }
    CHECK(!pool.AllocateForDomain(std::string(256, 'x')));
}

void SharedAddresses() {
    const auto prefix = "Local\\CodexProxy_Test_" + std::to_string(GetCurrentProcessId());
    VirtualIpPool a("198.18.0.0/20", prefix), b("198.18.0.0/20", prefix);
    std::array<uint32_t, 1000> slots{};
    auto assign = [&](VirtualIpPool& pool, size_t start) {
        for (size_t i = start; i < slots.size(); i += 2) {
            auto name = std::to_string(i) + ".test";
            slots[i] = pool.AllocateForDomain(name);
            CHECK(slots[i] && pool.Contains(slots[i]));
            CHECK(slots[i] == pool.AllocateForDomain(name));
        }
    };
    std::thread peer(assign, std::ref(b), 1);
    assign(a, 0);
    peer.join();
    CHECK(std::set<uint32_t>(slots.begin(), slots.end()).size() == slots.size());
    for (trial = 0; trial < slots.size(); ++trial) {
        CHECK((trial % 2 ? a : b).LookupDomain(slots[trial]) == std::to_string(trial) + ".test");
        CHECK((ntohl(slots[trial]) & 4095) >= 1 && (ntohl(slots[trial]) & 4095) <= 4094);
    }
    VirtualIpPool tiny("198.18.0.0/30", prefix + "_tiny");
    uint32_t last = 0;
    for (trial = 0; trial < 4097; ++trial) {
        last = tiny.AllocateForDomain(std::to_string(trial));
        CHECK((ntohl(last) & 3) == 1 + trial % 2);
        CHECK(tiny.LookupDomain(last) == std::to_string(trial));
    }
    VirtualIpPool view("198.18.0.0/30", prefix + "_tiny");
    CHECK(view.LookupDomain(last) == "4096");
    CHECK(tiny.AllocateForDomain("4097") != last);
    CHECK(tiny.AllocateForDomain("4098") == last);
    CHECK(view.LookupDomain(last) == "4098");
    CHECK(view.AllocateForDomain("4096") != last);
    CHECK(tiny.LookupDomain(last) == "4098");
    for (auto bits : {"31", "32"}) {
        VirtualIpPool empty(std::string("198.18.0.0/") + bits, prefix + bits);
        CHECK(empty.AllocateForDomain("x") == 0);
    }
    VirtualIpPool full("0.0.0.0/0", prefix + "_full");
    CHECK(ntohl(full.AllocateForDomain("a.test")) == 1);
}

void Status() {
    for (trial = 0; trial < 1000; ++trial) {
        std::string id(Pick(64), 'x');
        for (char& c : id) c = char(rng());
        const auto pid = rng();
        const int64_t time = int64_t(rng()) * 1000;
        const bool ok = Pick(2) != 0;
        const auto encoded = RuntimeState::FormatLoadStatusJson(id, ok, pid, id, time);
        const auto j = Json::parse(encoded);
        CHECK(j["pid"] == pid && j["time"] == time && j["process"] == j["identity"]);
        CHECK(RuntimeState::MatchesPreviousSuccess(encoded, id) == ok);
        CHECK(!RuntimeState::MatchesPreviousSuccess(encoded, id + "#"));
        CHECK(!RuntimeState::MatchesPreviousSuccess(encoded.substr(0, encoded.size()/2), id));
    }
    Json status = {{"v", 1}, {"identity", ""}, {"success", true}};
    for (auto key : {"v", "success", "identity"}) {
        auto bad = status;
        bad.erase(key);
        CHECK(!RuntimeState::MatchesPreviousSuccess(bad.dump(), ""));
        for (auto value : Json::parse(R"([{},[],null,false,0,1.5,"wrong",4294967297])")) {
            bad[key] = value;
            CHECK(!RuntimeState::MatchesPreviousSuccess(bad.dump(), ""));
        }
    }
}

void Config() {
    // Always use a dedicated absolute file. Do not pick up the installed application's config.
    char dir[MAX_PATH], file[MAX_PATH];
    const auto n = GetTempPathA(MAX_PATH, dir);
    CHECK(n && n < MAX_PATH && GetTempFileNameA(dir, "cpv", 0, file));
    RuntimeConfig cfg;
    auto load = [&](Json data) {
        if (!data.contains("log_level")) data["log_level"] = "error";
        std::ofstream stream(file);
        stream << data;
        stream.close();
        CHECK(stream.good());
        return cfg.Load(file);
    };
    const Json values = Json::parse(R"([0,-1,1,443,65535,65536,4294967296,4294967739,18446744073709551615,2.5])");
    for (auto v : values) {
        CHECK(load({{"proxy", {{"port", v}}}, {"timeout", {{"send", v}}}}));
        const auto d = v.get<double>();
        CHECK(cfg.proxy.port == (v.is_number_integer() && d >= 0 && d <= 65535 ? int(d) : 7890));
        CHECK(cfg.timeouts.sendMs == (v.is_number_integer() && d > 0 && d <= INT_MAX ? int(d) : 5000));
    }
    CHECK(load(Json::parse(R"({"timeout":{"connect":2147483647,"send":2147483647,"recv":2147483647},
        "proxy_rules":{"allowed_ports":[0,65536,-1,"x"],"routing":{"rules":[
        {"domains":["x"],"ports":[80],"action":"direct"},
        {"domains":["x"],"protocols":false,"action":"direct"}]}}})")));
    CHECK(cfg.timeouts.BudgetMs() == INT_MAX);
    CHECK(cfg.policy.allowedPorts == std::vector<uint16_t>({80,443}));
    CHECK(cfg.policy.Evaluate("x", "", false, 443, "tcp").action == "proxy");
    CHECK(load(Json::parse(R"({"proxy":{"port":8888},"proxy_rules":{"allowed_ports":[]}})")));
    CHECK(cfg.policy.allowedPorts.empty() && cfg.policy.IsPortPermitted(123));
    CHECK(!load(Json::parse(R"({"proxy":{"port":9999},"desktop":{"chromium_proxy_args":"bad"},"log_level":"warn"})")));
    CHECK(cfg.proxy.port == 8888 && RuntimeLog::CurrentLevel() == LogSeverity::Error);
    CHECK(load(Json::object()) && cfg.proxy.port == 7890 && !cfg.policy.IsPortPermitted(123));
    CHECK(load(Json::parse(R"({"proxy":{"type":" HTTPS ","user":"legacy","username":"current","pass":"x"},
        "proxy_rules":{"dns_mode":" Proxy ","udp_mode":" Direct ","udp_fallback":"Bad","ipv6_mode":"BLOCK",
        "routing":{"default_action":"DIRECT","priority_mode":"Number"}},"ui":{"load_notify":" Message_Box "}})")));
    CHECK(cfg.proxy.protocol == "http" && cfg.proxy.username == "current" && cfg.proxy.password == "x");
    CHECK(cfg.policy.dnsMode == "proxy" && cfg.policy.udpMode == "direct" && cfg.policy.udpFallback == "block");
    CHECK(cfg.policy.ipv6Mode == "block" && cfg.policy.routing.defaultAction == "direct" &&
          cfg.policy.routing.priorityMode == "number" && cfg.uiLoadNotify == "messagebox");
    CHECK(load(Json::parse(R"({"proxy":false,"proxy_rules":42,"desktop":"invalid","ui":null})")));
    CHECK(cfg.proxy.protocol == "socks5" && cfg.policy.udpMode == "auto" && cfg.uiLoadNotify == "once");
    CHECK(DeleteFileA(file));
}

void AtomicFiles() {
    wchar_t dir[MAX_PATH], file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, dir) && GetTempFileNameW(dir, L"cpr", 0, file));
    for (unsigned n : {0u, 1u, 8191u, 8192u, 8193u, 65535u, 65536u, 65537u, 131073u}) {
        std::string blob(n, 0);
        for (auto& ch : blob) ch = char(rng());
        CHECK(fs_io::WriteTextAtomic(file, blob));
        bool ok = false;
        CHECK(fs_io::ReadTextFile(file, n, &ok) == blob && ok);
        if (n) CHECK(fs_io::ReadTextFile(file, n - 1, &ok).empty() && !ok);
    }
    CHECK(DeleteFileW(file));
}

void LaunchArguments() {
    using CodexCliLauncher::ExtractFirstToken;
    using CodexCliLauncher::SkipFirstCommandLineToken;
    CHECK(ExtractFirstToken(L"\t   ").empty() && SkipFirstCommandLineToken(L"\t  ").empty());
    CHECK(ExtractFirstToken(L"\t\"unterminated x  ") == L"\"unterminated x");
    CHECK(SkipFirstCommandLineToken(L"\"unfinished x").empty());
    CHECK(InsertFlagsAfterArgv0(L" \t\"a b\"arg", L"--x") == L" \t\"a b\" --x arg");
    CHECK(InsertFlagsAfterArgv0(L" \t ", L"--x") == L"--x");
    for (trial = 0; trial < 600; ++trial) {
        const auto id = std::to_wstring(rng());
        auto path = std::wstring(Pick(2) ? L"C:\\My Apps\\" : L"D:\\tools\\") + id + L"\\codex.exe";
        const auto args = L"exec \"hello " + id + L"\"";
        const auto cmd = CodexCliLauncher::BuildAutoCodexCommandLine(path, args);
        CHECK(CodexCliLauncher::ExtractFirstToken(cmd) == path);
        CHECK(CodexCliLauncher::SkipFirstCommandLineToken(cmd) == args);
        CHECK(CodexCliLauncher::ParseAfterSelf(L"--exec " + cmd).explicitCommandLine == cmd);
        CHECK(CodexCliLauncher::ParseAfterSelf(args).codexArgs == args);
        CHECK(CodexCliLauncher::ParseAfterSelf(cmd).explicitTarget);
        const std::wstring lead(Pick(6), L'\t'), gap(1 + Pick(6), L' ');
        const auto raw = lead + L"\"" + path + L"\"" + gap + args;
        CHECK(ExtractFirstToken(raw) == path && SkipFirstCommandLineToken(raw) == args);
        CHECK(InsertFlagsAfterArgv0(raw, L"--x") == lead + L"\"" + path + L"\" --x" + gap + args);

        const auto config = path + L".json";
        const auto block = CodexNativeHook::BuildPackageEnvironmentBlock(config);
        CHECK(std::wstring(block.data()) == L"CODEX_PROXY_CONFIG=" + config);
        CHECK(block.size() == std::wcslen(block.data()) + 2 && block.back() == 0);
        const auto pid = 1 + Pick(1000000);
        const auto parsed = CodexNativeHook::ParseArgs({L"-p", std::to_wstring(pid), L"-tid", L"0x12"});
        CHECK(parsed.pid == pid && parsed.tid == 18);

        std::string leaf = Pick(2) ? "chatgpt.exe" : "codex.exe";
        for (auto& ch : leaf) if (Pick(2)) ch = char(std::toupper(static_cast<unsigned char>(ch)));
        const auto quoted = "\"C:\\My Apps\\" + leaf + "\" --version";
        CHECK(ResolveChildExecutableNameA(nullptr, quoted.c_str()) == leaf);
        const bool desktop = AsciiLower(leaf) == "chatgpt.exe";
        CHECK(IsCodexDesktopExecutable(leaf) == desktop && IsCodexCliExecutable(leaf) != desktop);
        CHECK(!IsCodexCliExecutable("other" + std::to_string(rng()) + ".exe"));
        const std::wstring prefix = L"\"C:\\My Apps\\ChatGPT.exe\"";
        const auto suffix = L" --single-argument codex://open/" + id;
        const int port = 1 + Pick(65535);
        std::wstring out;
        CHECK(BuildDesktopProxyCommandLine(leaf, prefix + suffix, true, L"http", L"::1", port, false, &out) == desktop);
        if (desktop) {
            CHECK(out.find(prefix + L" --proxy-server=http://[::1]:" + std::to_wstring(port)) == 0);
            CHECK(out.substr(out.size()-suffix.size()) == suffix);
            std::wstring other;
            CHECK(!BuildDesktopProxyCommandLine(leaf, out, true, L"http", L"::1", port, false, &other));
            CHECK(!BuildDesktopProxyCommandLine(leaf, prefix + suffix, true, L"http", L"::1", port, true, &other));
        }
    }
}
} // namespace

int main() {
    loopback::Winsock sockets;
    RuntimeLog::SetLevel(LogSeverity::Error);
    Addresses();
    SharedAddresses();
    Status();
    Config();
    AtomicFiles();
    LaunchArguments();
}
