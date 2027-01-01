#pragma once

// CodexLauncher.exe 的纯逻辑部分（不调用 Win32 API，便于单元测试）。
// 处理 Chromium 原生代理参数拼接、路径规范化与目标命令行构造。

#include "LauncherText.hpp"

namespace CodexDesktopLauncher {

using codex_proxy::launcher::QuoteIfNeeded;
using codex_proxy::launcher::ToLowerCopy;

inline bool ContainsInsensitive(const std::wstring& haystack, const std::wstring& needle) {
    if (needle.empty()) return true;
    return ToLowerCopy(haystack).find(ToLowerCopy(needle)) != std::wstring::npos;
}

// 为 Electron / Chromium 桌面端构造可选的原生代理参数，让受沙箱隔离的 NetworkService 也走本地代理。
// 约束：
//   - 仅当 chromiumProxyArgs=true、port>0、host 非空且未配置用户名/密码时附加（Chromium 命令行不支持代理鉴权）；
//   - 若用户传入的 cmdArgs 已包含 --proxy-server=，尊重用户显式参数，不重复拼接。
inline std::wstring BuildChromiumProxyArgs(
    bool chromiumProxyArgs,
    const std::wstring& proxyType,
    const std::wstring& proxyHost,
    int proxyPort,
    bool hasProxyAuth,
    const std::wstring& userCmdArgs) {
    if (!chromiumProxyArgs || proxyPort <= 0 || proxyHost.empty() || hasProxyAuth) {
        return L"";
    }
    if (ContainsInsensitive(userCmdArgs, L"--proxy-server")) {
        return L"";
    }

    const std::wstring lowerType = ToLowerCopy(proxyType);
    const std::wstring scheme = (lowerType == L"http" || lowerType == L"https") ? L"http" : L"socks5";
    const bool isIpv6Literal =
        proxyHost.find(L':') != std::wstring::npos && proxyHost.front() != L'[';
    const std::wstring formattedHost = isIpv6Literal ? (L"[" + proxyHost + L"]") : proxyHost;

    std::wstring args = L"--proxy-server=" + scheme + L"://" + formattedHost + L":" + std::to_wstring(proxyPort);
    if (!ContainsInsensitive(userCmdArgs, L"--proxy-bypass-list")) {
        args += L" --proxy-bypass-list=\"localhost;127.0.0.1;[::1];<local>\"";
    }
    return args;
}

inline std::wstring BuildDesktopCommandLine(
    const std::wstring& targetExe,
    const std::wstring& extraProxyArgs,
    const std::wstring& userCmdArgs) {
    std::wstring cmd = QuoteIfNeeded(targetExe);
    if (!extraProxyArgs.empty()) {
        cmd += L" " + extraProxyArgs;
    }
    if (!userCmdArgs.empty()) {
        cmd += L" " + userCmdArgs;
    }
    return cmd;
}

inline bool IsWindowsAppsReadOnlyPath(const std::wstring& path) {
    const std::wstring lower = ToLowerCopy(path);
    return lower.find(L"\\windowsapps\\") != std::wstring::npos ||
           lower.find(L"/windowsapps/") != std::wstring::npos;
}

}  // namespace CodexDesktopLauncher
