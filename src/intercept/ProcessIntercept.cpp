#include "InterceptState.hpp"
#include "CommandLineAugment.hpp"
#include "ProcessClassifier.hpp"
#include "../inject/RemoteDllLoader.hpp"

#include <MinHook.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <sstream>
#include <unordered_set>

namespace codex_proxy::intercept {

namespace {

std::wstring g_proxyCmdLineW;
std::string g_proxyCmdLineA;

std::mutex g_skipLogMu;
std::unordered_set<std::string> g_loggedSkipped;
constexpr size_t kMaxSkippedLogSet = 256;

std::once_flag g_codexChildCompatLogOnce;
std::once_flag g_exitIpProbeOnce;

LPWSTR WINAPI DetourGetCommandLineW() {
    if (!g_proxyCmdLineW.empty()) return g_proxyCmdLineW.data();
    return State().orig.getCommandLineW ? State().orig.getCommandLineW() : nullptr;
}

LPSTR WINAPI DetourGetCommandLineA() {
    if (!g_proxyCmdLineA.empty()) return g_proxyCmdLineA.data();
    return State().orig.getCommandLineA ? State().orig.getCommandLineA() : nullptr;
}

std::string HexDword(DWORD v) {
    char buf[16] = {'0', 'x'};
    const auto r = std::to_chars(buf + 2, buf + sizeof(buf), v, 16);
    return r.ec == std::errc() ? std::string(buf, r.ptr) : std::string("0x?");
}

void ResumeChildThread(const PROCESS_INFORMATION& pi, const std::string& ctx) {
    const DWORD prev = ResumeThread(pi.hThread);
    if (prev == static_cast<DWORD>(-1)) {
        RuntimeLog::Error("[进程] ResumeThread 失败: " + ctx + ", err=" + std::to_string(GetLastError()));
    } else if (prev > 1) {
        RuntimeLog::Warn("[进程] ResumeThread 后仍存在挂起计数: " + ctx + ", remain=" + std::to_string(prev - 1));
    }
}

bool ShouldAutoInheritCodexChild(const RuntimeConfig& cfg, const std::string& childName) {
    if (!cfg.childInjection) return false;
    if (AsciiLower(cfg.childInjectionMode) == "inherit") return false;
    if (!IsCodexDesktopNetworkChild(childName)) return false;
    const std::string parent = CurrentProcessLeafName();
    return IsCodexDesktopExecutable(parent) || IsCodexCliExecutable(parent);
}

void HandlePostCreateProcess(
    const char* apiTag,
    const std::string& childName,
    const std::wstring& cmdLineWide,
    DWORD origFlags,
    DWORD effFlags,
    const PROCESS_INFORMATION& pi) {
    const auto& cfg = RuntimeConfig::Instance();
    const std::string ctx =
        std::string("api=") + apiTag +
        ", parent_pid=" + std::to_string(GetCurrentProcessId()) +
        ", child_pid=" + std::to_string(pi.dwProcessId) +
        ", flags=" + HexDword(origFlags) + "->" + HexDword(effFlags) +
        ", child=" + childName;

    const bool excluded = cfg.IsChildExcluded(childName) ||
                          (!cmdLineWide.empty() && IsNonNetworkChromiumHelper(cmdLineWide));
    const bool codexAuto = !excluded && ShouldAutoInheritCodexChild(cfg, childName);
    const bool injectNow = !excluded &&
                           (AsciiLower(cfg.childInjectionMode) == "inherit" ||
                            cfg.MatchesTargetProcess(childName) ||
                            codexAuto);

    if (!injectNow) {
        bool logOnce = false;
        {
            std::lock_guard<std::mutex> lock(g_skipLogMu);
            if (g_loggedSkipped.size() >= kMaxSkippedLogSet) g_loggedSkipped.clear();
            logOnce = g_loggedSkipped.insert(childName).second;
        }
        if (logOnce) {
            RuntimeLog::Info(
                (excluded ? "[进程] 跳过排除子进程: " : "[进程] 跳过非目标子进程: ") + ctx);
        }
    } else {
        if (codexAuto) {
            std::call_once(g_codexChildCompatLogOnce, [&]() {
                RuntimeLog::Info("[进程/Codex] 自动继承注入桌面后端子进程链: " + childName);
            });
        }
        const std::wstring dllPath = RemoteDllLoader::CurrentDllPath();
        std::string errMsg;
        if (!dllPath.empty() && RemoteDllLoader::Inject(pi.hProcess, dllPath, &errMsg)) {
            RuntimeLog::Info("[进程] 子进程注入成功: " + ctx);
        } else {
            RuntimeLog::Error("[进程] 子进程注入失败: " + ctx +
                              (errMsg.empty() ? std::string{} : (", reason=" + errMsg)));
        }
    }

    if ((origFlags & CREATE_SUSPENDED) == 0) {
        ResumeChildThread(pi, ctx);
    }
}

void LogCreateFailureIfTarget(const char* apiTag, const std::string& childName, DWORD err) {
    if (childName.empty() || !RuntimeConfig::Instance().MatchesTargetProcess(childName)) return;
    RuntimeLog::Warn(
        std::string("[进程] 目标子进程创建失败: api=") + apiTag +
        ", child=" + childName + ", err=" + std::to_string(err));
}

bool LooksLikeHostingAsn(const std::string& org) {
    const std::string lower = AsciiLower(org);
    static constexpr const char* kTokens[] = {
        "digitalocean", "linode", "vultr", "hetzner", "ovh", "leaseweb", "contabo",
        "oracle cloud", "google cloud", "azure", "amazon", "aws", "alibaba cloud",
        "tencent cloud", "cloudflare", "datacenter", "data center", "hosting", "colo",
    };
    for (const char* kw : kTokens) {
        if (lower.find(kw) != std::string::npos) return true;
    }
    return false;
}

DWORD WINAPI ExitIpProbeWorker(LPVOID) {
    Sleep(2000);
    const auto& cfg = RuntimeConfig::Instance();
    if (cfg.proxy.port <= 0 || cfg.proxy.host.empty()) return 0;

    SOCKET sock = ConnectControlTcpToUpstream(cfg.proxy);
    if (sock == INVALID_SOCKET) {
        RuntimeLog::Warn("[诊断/出口IP] 连接代理失败, wsa=" + std::to_string(WSAGetLastError()));
        return 0;
    }
    ApplySocketTimeouts(sock, cfg.timeouts.recvMs, cfg.timeouts.sendMs);

    const bool viaHttp = (cfg.proxy.protocol == "http");
    bool ready = viaHttp ? true : tunnel::OpenSocks5TcpTunnel(sock, "ipinfo.io", 80);
    if (!ready) {
        CloseSocketRaw(sock);
        RuntimeLog::Warn("[诊断/出口IP] 隧道握手失败");
        return 0;
    }

    std::ostringstream req;
    req << "GET " << (viaHttp ? "http://ipinfo.io/json" : "/json") << " HTTP/1.1\r\n"
        << "Host: ipinfo.io\r\n";
    if (viaHttp && cfg.proxy.HasCredentials()) {
        req << "Proxy-Authorization: Basic "
            << tunnel::EncodeBase64(cfg.proxy.username + ":" + cfg.proxy.password) << "\r\n";
    }
    req << "Connection: close\r\nUser-Agent: codex-proxy/2.0\r\n\r\n";
    const std::string reqStr = req.str();
    if (!net::SendExact(sock, reqStr.data(), static_cast<int>(reqStr.size()), cfg.timeouts.sendMs)) {
        CloseSocketRaw(sock);
        return 0;
    }

    std::string resp;
    char buf[1024];
    while (resp.size() < 8192) {
        const int n = recv(sock, buf, static_cast<int>(std::min<size_t>(sizeof(buf), 8192 - resp.size())), 0);
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    CloseSocketRaw(sock);

    const size_t bodyPos = resp.find("\r\n\r\n");
    if (bodyPos == std::string::npos) return 0;
    const auto doc = nlohmann::json::parse(resp.substr(bodyPos + 4), nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) return 0;

    const std::string ip = doc.value("ip", std::string{});
    const std::string country = doc.value("country", std::string{});
    const std::string org = doc.value("org", std::string{});
    if (ip.empty()) return 0;

    if (LooksLikeHostingAsn(org)) {
        RuntimeLog::Warn("[诊断/出口IP] 检测到机房/托管特征出口: ip=" + ip + ", country=" + country + ", org=" + org);
    } else {
        RuntimeLog::Info("[诊断/出口IP] 代理出口探测完成: ip=" + ip + ", country=" + country + ", org=" + org);
    }
    return 0;
}

} // namespace

void StartExitIpProbeOnce() {
    const std::string name = CurrentProcessLeafName();
    if (!IsCodexDesktopExecutable(name) && !IsCodexCliExecutable(name)) return;
    std::call_once(g_exitIpProbeOnce, []() {
        if (HANDLE th = CreateThread(nullptr, 0, ExitIpProbeWorker, nullptr, 0, nullptr)) {
            CloseHandle(th);
        }
    });
}

void InstallDesktopCommandLineHook() {
    const auto& cfg = RuntimeConfig::Instance();
    const std::string procName = CurrentProcessLeafName();
    const wchar_t* raw = GetCommandLineW();
    if (!raw || !*raw) return;

    std::wstring augmented;
    if (!BuildDesktopProxyCommandLine(
            procName,
            std::wstring(raw),
            cfg.desktop.chromiumProxyArgs,
            Utf8ToWide(cfg.proxy.protocol),
            Utf8ToWide(cfg.proxy.host),
            cfg.proxy.port,
            cfg.proxy.HasCredentials(),
            &augmented)) {
        return;
    }

    g_proxyCmdLineW = augmented;
    g_proxyCmdLineA = WideToAnsi(augmented);

    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    const wchar_t* modW = (kb && GetProcAddress(kb, "GetCommandLineW")) ? L"kernelbase.dll" : L"kernel32.dll";
    const wchar_t* modA = (kb && GetProcAddress(kb, "GetCommandLineA")) ? L"kernelbase.dll" : L"kernel32.dll";

    const bool okW = MH_CreateHookApi(
        modW, "GetCommandLineW",
        reinterpret_cast<LPVOID>(DetourGetCommandLineW),
        reinterpret_cast<LPVOID*>(&State().orig.getCommandLineW)) == MH_OK;
    MH_CreateHookApi(
        modA, "GetCommandLineA",
        reinterpret_cast<LPVOID>(DetourGetCommandLineA),
        reinterpret_cast<LPVOID*>(&State().orig.getCommandLineA));

    if (okW) {
        RuntimeLog::Info(
            "[桌面端] 已注入 Chromium 原生代理参数 -> " +
            cfg.proxy.protocol + "://" + cfg.proxy.host + ":" + std::to_string(cfg.proxy.port));
    } else {
        RuntimeLog::Warn("[桌面端] GetCommandLineW 挂载失败，Chromium NetworkService 将不继承命令行代理");
    }
}

BOOL WINAPI DetourCreateProcessW(
    LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES procAttr, LPSECURITY_ATTRIBUTES thAttr,
    BOOL inherit, DWORD flags, LPVOID env, LPCWSTR cwd, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi) {
    auto orig = State().orig.createProcessW;
    if (!orig) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    const bool inject = RuntimeConfig::Instance().childInjection && ((flags & CREATE_SUSPENDED) == 0);
    const DWORD effFlags = inject ? (flags | CREATE_SUSPENDED) : flags;
    const BOOL ok = orig(app, cmd, procAttr, thAttr, inherit, effFlags, env, cwd, si, pi);

    const std::string child = ResolveChildExecutableNameA(
        app ? WideToUtf8(app).c_str() : nullptr,
        cmd ? WideToUtf8(cmd).c_str() : nullptr);
    if (ok && inject && pi) {
        HandlePostCreateProcess("CreateProcessW", child, cmd ? std::wstring(cmd) : std::wstring{}, flags, effFlags, *pi);
    } else if (!ok && RuntimeConfig::Instance().childInjection) {
        const DWORD err = GetLastError();
        LogCreateFailureIfTarget("CreateProcessW", child, err);
        SetLastError(err);
    }
    return ok;
}

BOOL WINAPI DetourCreateProcessA(
    LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES procAttr, LPSECURITY_ATTRIBUTES thAttr,
    BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi) {
    auto orig = State().orig.createProcessA;
    if (!orig) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    const bool inject = RuntimeConfig::Instance().childInjection && ((flags & CREATE_SUSPENDED) == 0);
    const DWORD effFlags = inject ? (flags | CREATE_SUSPENDED) : flags;
    const BOOL ok = orig(app, cmd, procAttr, thAttr, inherit, effFlags, env, cwd, si, pi);

    const std::string child = ResolveChildExecutableNameA(app, cmd);
    if (ok && inject && pi) {
        HandlePostCreateProcess("CreateProcessA", child, cmd ? Utf8ToWide(cmd) : std::wstring{}, flags, effFlags, *pi);
    } else if (!ok && RuntimeConfig::Instance().childInjection) {
        const DWORD err = GetLastError();
        LogCreateFailureIfTarget("CreateProcessA", child, err);
        SetLastError(err);
    }
    return ok;
}

} // namespace codex_proxy::intercept
