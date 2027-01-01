#include "Loopback.hpp"
#include "Property.hpp"

using namespace codex_proxy;
using namespace property;

namespace {
void Prefixes() {
    for (trial = 0; trial < 32; ++trial) {
        const uint32_t ip = rng();
        in_addr addr{ };
        addr.s_addr = htonl(ip);
        char str[INET6_ADDRSTRLEN];
        CHECK(inet_ntop(AF_INET, &addr, str, sizeof(str)));
        uint32_t decoded = 0;
        CHECK(PolicyEngine::ParseIpv4Address(str, &decoded) && decoded == ip);
        for (const char* suffix : {".", ".0", ".123", ".test", ":1", "x"}) {
            CHECK(!PolicyEngine::ParseIpv4Address(std::string(str) + suffix, &decoded));
            CHECK(decoded == ip);
        }
        for (int bits = 0; bits <= 32; ++bits) {
            Ipv4Prefix p;
            CHECK(PolicyEngine::ParseCidrV4(std::string(str) + "/" + std::to_string(bits), &p));
            CHECK(p.AddressCount() == (uint64_t{1} << (32 - bits)));
            CHECK(PolicyEngine::MatchesPrefixV4(ip, p));
            for (int bit = 0; bit < 32; ++bit)
                CHECK(PolicyEngine::MatchesPrefixV4(ip ^ (0x80000000u >> bit), p) == (bit >= bits));
        }

        in6_addr a6{};
        for (auto& byte : a6.u.Byte) byte = static_cast<uint8_t>(rng());
        CHECK(inet_ntop(AF_INET6, &a6, str, sizeof(str)));
        std::array<uint8_t, 16> raw{};
        CHECK(PolicyEngine::ParseIpv6Address(str, &raw));
        CHECK(std::memcmp(raw.data(), &a6, 16) == 0);
        CHECK(!PolicyEngine::ParseIpv6Address(std::string(str) + std::string("\0z", 2), &raw));
        for (int bits = 0; bits <= 128; ++bits) {
            Ipv6Prefix p;
            CHECK(PolicyEngine::ParseCidrV6(std::string(str) + "/" + std::to_string(bits), &p));
            CHECK(PolicyEngine::MatchesPrefixV6(raw, p));
            for (int bit = 0; bit < 128; ++bit) {
                auto flipped = raw;
                flipped[bit / 8] ^= 0x80u >> (bit % 8);
                CHECK(PolicyEngine::MatchesPrefixV6(flipped, p) == (bit >= bits));
                if (bit >= bits) CHECK((p.bytes[bit / 8] & (0x80u >> (bit % 8))) == 0);
            }
        }
    }
    std::array<uint8_t, 16> bytes{};
    for (auto bad : {"1.2.3.4::", "1:2:3:4:5:6:7:8::", "1::2::3", "::ffff:1.2.3.4.5"})
        CHECK(!PolicyEngine::ParseIpv6Address(bad, &bytes));
    for (int n : {-1, 129, 256}) CHECK(!PolicyEngine::MatchesPrefixV6(bytes, Ipv6Prefix{{}, n}));
}

bool Glob(std::string_view pattern, std::string_view name) {
    if (name.empty() || pattern.empty()) return false;
    if (pattern[0] == '.' && pattern.find_first_of("*?") == pattern.npos) {
        return name == pattern.substr(1) || (name.size() > pattern.size() &&
               name.substr(name.size() - pattern.size()) == pattern);
    }
    std::vector<int> row(name.size() + 1);
    row[0] = 1;
    for (char c : pattern) {
        auto prev = row;
        row[0] = c == '*' && prev[0];
        for (size_t j = 1; j <= name.size(); ++j)
            row[j] = c == '*' ? row[j - 1] || prev[j] : prev[j - 1] && (c == '?' || name[j - 1] == c);
    }
    return row.back() != 0;
}

void PatternsAndPorts() {
    for (trial = 0; trial < 10000; ++trial) {
        std::string p(Pick(12), 'x'), name(Pick(12), 'x');
        for (auto& c : p) c = "ab.?*"[Pick(5)];
        for (auto& c : name) c = "ab.*"[Pick(4)];
        CHECK(PolicyEngine::MatchesDomain(p, name) == Glob(p, name));
        const auto a = Pick(65536), b = Pick(65536);
        PortSpan span;
        CHECK(PolicyEngine::ParsePortSpan(" " + std::to_string(a) + " - " + std::to_string(b), &span));
        CHECK(span.minPort == std::min(a, b) && span.maxPort == std::max(a, b));
        CHECK(!PolicyEngine::ParsePortSpan(std::to_string(a) + " 1", &span));
    }
    CHECK(PolicyEngine::MatchesDomain("*a", "*xa"));
    PolicyEngine policy;
    policy.allowedPorts = {443, 80, 443, 65535, 1};
    policy.Compile();
    for (trial = 0; trial <= 65535; ++trial) {
        CHECK(policy.IsPortPermitted(static_cast<uint16_t>(trial)) ==
              (trial == 443 || trial == 80 || trial == 65535 || trial == 1));
    }
}

// Linear oracle over source rules, independent of the compiled index. The
// generator restricts CIDRs and port spans so the oracle needs no proxy parser.
void Rules() {
    PolicyEngine policy;
    auto& table = policy.routing;
    table.bypassPrivateNetworks = false;
    const char* domains[] = {"a.test", "b.test", ".test", "*.test", "?.test", "other", ""};
    for (trial = 0; trial < 300; ++trial) {
        table.entries.clear();
        table.priorityMode = Pick(2) ? "number" : "order";
        table.defaultAction = Pick(2) ? "proxy" : "direct";
        table.enabled = Pick(8) != 0;
        for (int i = 0; i < 20; ++i) {
            RouteRuleSpec r;
            r.enabled = Pick(4) != 0;
            r.priority = int(Pick(5)) - 2;
            r.name = std::to_string(i);
            r.action = Pick(2) ? "direct" : "proxy";
            if (Pick(2)) r.protocols = {Pick(2) ? "udp" : "tcp"};
            if (Pick(2)) r.ports = {"443-80"};
            if (Pick(3) == 0) r.cidrsV4 = {"10.0.0.0/8"};
            if (Pick(3) == 0) r.cidrsV6 = {"2001:db8::/32"};
            r.domains = {domains[Pick(7)], domains[Pick(7)]};
            table.entries.push_back(r);
        }
        policy.Compile();
        for (int j = 0; j < 64; ++j) {
            const std::string host = domains[Pick(2) ? Pick(2) : 5 + Pick(2)];
            const std::string proto = Pick(2) ? "tcp" : "udp";
            const uint16_t ports[] = {0, 79, 80, 443, 444};
            const auto port = ports[Pick(5)];
            const bool v6 = Pick(2) != 0, hit = Pick(2) != 0;
            const auto ip = v6 ? (hit ? "2001:db8::7" : "fc00::1") : (hit ? "10.2.3.4" : "198.18.0.1");
            const RouteRuleSpec* winner = nullptr;
            if (table.enabled) for (const auto& r : table.entries) {
                if (!r.enabled || (!r.ports.empty() && (port < 80 || port > 443)) ||
                    (!r.protocols.empty() && r.protocols.front() != proto)) continue;
                bool match = hit && (v6 ? !r.cidrsV6.empty() : !r.cidrsV4.empty());
                for (auto& p : r.domains) match |= Glob(p, host);
                if (match && (!winner || (table.priorityMode == "number" && r.priority > winner->priority)))
                    winner = &r;
            }
            auto check = [&](const RouteVerdict& v) {
                CHECK(v.matchedRule == (winner != nullptr));
                CHECK(v.ruleName == (winner ? winner->name : ""));
                CHECK(v.action == (winner ? winner->action : table.defaultAction));
            };
            std::string query = host;
            if (!host.empty()) { query.front() -= 'a'-'A'; query += "."; }
            check(policy.Evaluate(query, ip, v6, port, proto == "tcp" ? "TCP" : "UDP"));
            sockaddr_in6 address{};
            address.sin6_family = AF_INET6;
            const auto mapped = v6 ? std::string(ip) : std::string("::ffff:") + ip;
            CHECK(inet_pton(AF_INET6, mapped.c_str(), &address.sin6_addr) == 1);
            check(policy.EvaluateEndpoint(query, reinterpret_cast<sockaddr*>(&address), port, proto));
            if (!v6) {
                sockaddr_in a{};
                a.sin_family = AF_INET;
                CHECK(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
                check(policy.EvaluateEndpoint(query, reinterpret_cast<sockaddr*>(&a), port, proto));
            }
        }
    }
    table = {};
    RouteRuleSpec invalid;
    invalid.domains = {"a.test"};
    invalid.ports = {"bad", "65536"};
    table.entries = {invalid};
    policy.Compile();
    CHECK(!policy.Evaluate("A.TEST.", "", false, 443, "tcp").matchedRule);
    CHECK(policy.stats.skippedPorts == 2);
    CHECK(policy.Evaluate("192.168.1.2", "", false, 443, "TCP").action == "direct");
}
} // namespace

int main() {
    loopback::Winsock sockets;
    RuntimeLog::SetLevel(LogSeverity::Error);
    Prefixes();
    PatternsAndPorts();
    Rules();
}
