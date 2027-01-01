#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>
#include <vector>

#include "intercept/CommandLineAugment.hpp"
#include "launcher/CodexNativeHookLogic.hpp"

int main() {
    {
        using namespace CodexNativeHook;

        auto a1 = ParseArgs({L"--attach", L"-p", L"12345", L"-tid", L"67890"});
        assert(a1.mode == Mode::Attach && a1.pid == 12345 && a1.tid == 67890);

        auto a2 = ParseArgs({L"/p", L"0x100", L"/tid", L"0x200"});
        assert(a2.mode == Mode::Attach && a2.pid == 0x100 && a2.tid == 0x200);

        auto a3 = ParseArgs({L"--enable", L"--package", L"OpenAI.Codex_26.1218.0_x64__2p2nqsd0c76g0", L"--silent"});
        assert(a3.mode == Mode::Enable && a3.silent &&
               a3.packageFullName == L"OpenAI.Codex_26.1218.0_x64__2p2nqsd0c76g0");

        assert(ParseArgs({L"--disable"}).mode == Mode::Disable);
        assert(ParseArgs({L"--sync", L"-q"}).mode == Mode::Sync);
        assert(ParseArgs({L"--status"}).mode == Mode::Status);

        assert(BuildDebuggerCommandLine(L"C:\\Tools\\Codex Proxy\\CodexNativeHook.exe") ==
               L"\"C:\\Tools\\Codex Proxy\\CodexNativeHook.exe\" --attach");

        const auto env = BuildPackageEnvironmentBlock(L"C:\\codex-proxy\\config.json");
        assert(env.size() >= 2 && env[env.size() - 1] == L'\0' && env[env.size() - 2] == L'\0');
        assert(std::wstring(env.data()) == L"CODEX_PROXY_CONFIG=C:\\codex-proxy\\config.json");

        // 回归测试：Windows 重启会清空 EnableDebugging 状态，相同版本号同步也必须重注册。
        const std::wstring v1 = L"OpenAI.Codex_26.1218.14179.0_x64__2p2nqsd0c76g0";
        const std::wstring v2 = L"OpenAI.Codex_26.1225.10000.0_x64__2p2nqsd0c76g0";
        assert(PlanSyncAction(v1, v1) == SyncAction::ReapplyCurrent);
        assert(PlanSyncAction(v1, v2) == SyncAction::ReapplyCurrent);
        assert(PlanSyncAction(L"", v1) == SyncAction::SkipNotArmed);
        assert(PlanSyncAction(v1, L"") == SyncAction::SkipMissingPackage);
        assert(ShouldRetryEnableExitCode(kComFailed));
        assert(!ShouldRetryEnableExitCode(kOk));
        assert(!ShouldRetryEnableExitCode(kAccessDenied));
        assert(!ShouldRetryEnableExitCode(kDllMissing));
    }

    {
        using namespace codex_proxy;

        assert(InsertFlagsAfterArgv0(L"\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe\"",
                                     L"--proxy-server=socks5://127.0.0.1:7890") ==
               L"\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe\" --proxy-server=socks5://127.0.0.1:7890");

        const std::wstring protoOut = InsertFlagsAfterArgv0(
            L"\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe\" --single-argument codex://open/demo",
            L"--proxy-server=socks5://127.0.0.1:7890");
        assert(protoOut ==
               L"\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe\" --proxy-server=socks5://127.0.0.1:7890 --single-argument codex://open/demo");

        std::wstring augmented;
        assert(BuildDesktopProxyCommandLine(
            "ChatGPT.exe",
            L"\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\ChatGPT.exe\" --open-skydive",
            true, L"socks5", L"127.0.0.1", 7890, false, &augmented));
        assert(augmented.find(L"--proxy-server=socks5://127.0.0.1:7890") != std::wstring::npos);
        assert(augmented.find(L"--open-skydive") != std::wstring::npos);
        assert(augmented.find(L"--proxy-server=") < augmented.find(L"--open-skydive"));

        assert(!BuildDesktopProxyCommandLine(
            "ChatGPT.exe",
            L"\"C:\\...\\ChatGPT.exe\" --type=utility --utility-sub-type=network.mojom.NetworkService",
            true, L"socks5", L"127.0.0.1", 7890, false, &augmented));
        assert(!BuildDesktopProxyCommandLine(
            "ChatGPT.exe",
            L"\"C:\\...\\ChatGPT.exe\" --proxy-server=http://127.0.0.1:8080",
            true, L"socks5", L"127.0.0.1", 7890, false, &augmented));
        assert(!BuildDesktopProxyCommandLine(
            "ChatGPT.exe", L"\"C:\\...\\ChatGPT.exe\"", true, L"socks5", L"127.0.0.1", 7890, true, &augmented));
        assert(!BuildDesktopProxyCommandLine(
            "ChatGPT.exe", L"\"C:\\...\\ChatGPT.exe\"", false, L"socks5", L"127.0.0.1", 7890, false, &augmented));
        assert(!BuildDesktopProxyCommandLine(
            "codex.exe", L"\"C:\\...\\codex.exe\" --version", true, L"socks5", L"127.0.0.1", 7890, false, &augmented));

        assert(IsNonNetworkChromiumHelper(
            L"\"C:\\...\\ChatGPT.exe\" --type=crashpad-handler --user-data-dir=C:\\tmp"));
        assert(!IsNonNetworkChromiumHelper(
            L"\"C:\\...\\ChatGPT.exe\" --type=utility --utility-sub-type=network.mojom.NetworkService"));
        assert(!IsNonNetworkChromiumHelper(L"\"C:\\...\\codex.exe\" app-server"));
    }

    return 0;
}
