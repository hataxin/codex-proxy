#pragma once

// codex-proxy.exe 的纯逻辑部分（不调用任何 Win32 API，便于单元测试）。
// 支持两种调用模式：
//   1) 直接代理 Codex CLI：codex-proxy.exe [codex 参数...]
//      自动发现本机 codex.exe 并透传全部参数；
//   2) 显式包装任意目标程序：codex-proxy.exe --exec <目标程序> [参数...]
//      或首参为 .exe 路径：codex-proxy.exe C:\path\to\codex.exe app-server
//      适用于 ACP / MCP / 自定义 Codex 路径。

#include "LauncherText.hpp"

namespace CodexCliLauncher {

using codex_proxy::launcher::FirstTokenEnd;
using codex_proxy::launcher::QuoteIfNeeded;
using codex_proxy::launcher::ToLowerCopy;

inline std::wstring SkipFirstCommandLineToken(const std::wstring& line) {
    const auto next = line.find_first_not_of(L" \t", FirstTokenEnd(line));
    return next == line.npos ? L"" : line.substr(next);
}

inline std::wstring ExtractFirstToken(std::wstring_view line) {
    line = line.substr(0, FirstTokenEnd(line));
    if (line.empty()) return {};
    line.remove_prefix(line.find_first_not_of(L" \t"));
    line = line.substr(0, line.find_last_not_of(L" \t") + 1);
    if (line.size() >= 2 && line.front() == L'"' && line.back() == L'"') line = line.substr(1, line.size() - 2);
    return std::wstring(line);
}

struct ParsedInvocation {
    bool showHelp = false;
    bool explicitTarget = false;
    std::wstring explicitCommandLine;  // 当 explicitTarget=true 时完整命令行（含目标 exe）
    std::wstring codexArgs;            // 当 explicitTarget=false 时透传给自动发现 codex.exe 的参数
};

// 解析去掉 argv[0] 后的参数行：
//   - "--proxy-help" -> 显示包装器帮助
//   - "--exec <cmd...>" 或 "-- <cmd...>" -> 显式目标模式
//   - 首参以 ".exe" 结尾（如 "C:\...\codex.exe app-server"） -> 显式目标模式
//   - 其它（含空串、"--version"、"exec ..." 等） -> 自动发现 codex.exe 并透传全部参数
inline ParsedInvocation ParseAfterSelf(const std::wstring& rest) {
    const auto first = ToLowerCopy(ExtractFirstToken(rest));
    if (first == L"--proxy-help") return {true, false, {}, {}};
    if (first == L"--exec" || first == L"--") return {false, true, SkipFirstCommandLineToken(rest), {}};
    if (first.size() >= 4 && first.compare(first.size() - 4, 4, L".exe") == 0) return {false, true, rest, {}};
    return {false, false, {}, rest};
}

inline std::wstring BuildAutoCodexCommandLine(const std::wstring& codexExePath, const std::wstring& args) {
    std::wstring quoted = QuoteIfNeeded(codexExePath);
    if (args.empty()) return quoted;
    return quoted + L" " + args;
}

enum ExitCode : int {
    kExitUsage = 2,
    kExitDllMissing = 3,
    kExitCreateFailed = 4,
    kExitInjectFailed = 5,
    kExitTargetNotFound = 6,
};

}  // namespace CodexCliLauncher
