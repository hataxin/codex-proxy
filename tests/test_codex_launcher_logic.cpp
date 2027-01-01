#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>

#include "launcher/CodexLauncherLogic.hpp"
#include "launcher/CodexProxyCliLogic.hpp"

int main() {
    // CLI 包装器命令行解析
    {
        using namespace CodexCliLauncher;

        assert(SkipFirstCommandLineToken(L"codex-proxy.exe --version") == L"--version");
        assert(SkipFirstCommandLineToken(L"\"C:\\My Tools\\codex-proxy.exe\" exec \"hello world\"") ==
               L"exec \"hello world\"");

        // 无参 -> 自动查找 codex.exe
        auto p0 = ParseAfterSelf(L"");
        assert(!p0.showHelp && !p0.explicitTarget && p0.codexArgs.empty());

        // 普通 codex 参数 -> 自动查找 codex.exe 并透传
        auto p1 = ParseAfterSelf(L"exec \"fix bug\" --model o3");
        assert(!p1.showHelp && !p1.explicitTarget);
        assert(p1.codexArgs == L"exec \"fix bug\" --model o3");

        // --proxy-help -> 显示帮助
        auto p2 = ParseAfterSelf(L"--proxy-help");
        assert(p2.showHelp);

        // --exec 显式目标模式
        auto p3 = ParseAfterSelf(L"--exec \"C:\\Program Files\\Codex\\codex.exe\" app-server");
        assert(!p3.showHelp && p3.explicitTarget);
        assert(p3.explicitCommandLine == L"\"C:\\Program Files\\Codex\\codex.exe\" app-server");

        // 首参为 .exe 时自动进入显式目标模式
        auto p4 = ParseAfterSelf(L"C:\\Users\\demo\\.local\\bin\\codex.exe --version");
        assert(!p4.showHelp && p4.explicitTarget);
        assert(p4.explicitCommandLine == L"C:\\Users\\demo\\.local\\bin\\codex.exe --version");

        // 带空格路径自动加引号
        assert(BuildAutoCodexCommandLine(L"C:\\My Dir\\codex.exe", L"--version") ==
               L"\"C:\\My Dir\\codex.exe\" --version");
        assert(BuildAutoCodexCommandLine(L"C:\\bin\\codex.exe", L"") == L"C:\\bin\\codex.exe");
    }

    // 桌面端启动器 Chromium 代理参数拼接
    {
        using namespace CodexDesktopLauncher;

        const std::wstring socks = BuildChromiumProxyArgs(true, L"socks5", L"127.0.0.1", 7890, false, L"");
        assert(socks == L"--proxy-server=socks5://127.0.0.1:7890 --proxy-bypass-list=\"localhost;127.0.0.1;[::1];<local>\"");

        const std::wstring http = BuildChromiumProxyArgs(true, L"http", L"127.0.0.1", 7890, false, L"");
        assert(http == L"--proxy-server=http://127.0.0.1:7890 --proxy-bypass-list=\"localhost;127.0.0.1;[::1];<local>\"");

        // IPv6 字面量应自动加方括号
        const std::wstring v6 = BuildChromiumProxyArgs(true, L"socks5", L"::1", 7890, false, L"");
        assert(v6.find(L"--proxy-server=socks5://[::1]:7890") == 0);

        // 带账密、关闭开关、端口为 0 或用户已手动传 --proxy-server 时均不附加
        assert(BuildChromiumProxyArgs(true, L"socks5", L"127.0.0.1", 7890, true, L"").empty());
        assert(BuildChromiumProxyArgs(false, L"socks5", L"127.0.0.1", 7890, false, L"").empty());
        assert(BuildChromiumProxyArgs(true, L"socks5", L"127.0.0.1", 0, false, L"").empty());
        assert(BuildChromiumProxyArgs(true, L"socks5", L"127.0.0.1", 7890, false, L"--proxy-server=direct://").empty());

        // WindowsApps 只读路径识别
        assert(IsWindowsAppsReadOnlyPath(L"C:\\Users\\demo\\AppData\\Local\\Microsoft\\WindowsApps\\chatgpt-desktop.exe"));
        assert(IsWindowsAppsReadOnlyPath(L"C:\\Program Files\\WindowsApps\\OpenAI.Codex_1.0\\app\\ChatGPT.exe"));
        assert(!IsWindowsAppsReadOnlyPath(L"C:\\Users\\demo\\AppData\\Local\\Programs\\Codex\\ChatGPT.exe"));
    }

    return 0;
}
