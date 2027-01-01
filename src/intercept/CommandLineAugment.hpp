#pragma once

#include <string>

#include "ProcessClassifier.hpp"
#include "../launcher/CodexLauncherLogic.hpp"

namespace codex_proxy {

inline bool IsChromiumSubprocessCommandLine(const std::wstring& cmdLine) {
    return CodexDesktopLauncher::ContainsInsensitive(cmdLine, L"--type=");
}

inline bool IsNonNetworkChromiumHelper(const std::wstring& cmdLine) {
    return CodexDesktopLauncher::ContainsInsensitive(cmdLine, L"--type=crashpad-handler");
}

inline std::wstring InsertFlagsAfterArgv0(const std::wstring& originalCmdLine, const std::wstring& extraFlags) {
    if (extraFlags.empty()) return originalCmdLine;
    const size_t pos = launcher::FirstTokenEnd(originalCmdLine);
    if (!pos) return extraFlags;
    std::wstring insertion = L" " + extraFlags;
    if (pos < originalCmdLine.size() && originalCmdLine[pos] != L' ' && originalCmdLine[pos] != L'\t')
        insertion += L' ';
    auto result = originalCmdLine;
    result.insert(pos, insertion);
    return result;
}

inline bool BuildDesktopProxyCommandLine(
    const std::string& processBaseName,
    const std::wstring& originalCmdLine,
    bool chromiumProxyArgs,
    const std::wstring& proxyType,
    const std::wstring& proxyHost,
    int proxyPort,
    bool hasProxyAuth,
    std::wstring* outAugmented) {
    if (!outAugmented) return false;
    outAugmented->clear();

    if (!IsCodexDesktopExecutable(processBaseName)) return false;
    if (IsChromiumSubprocessCommandLine(originalCmdLine)) return false;

    const std::wstring extra = CodexDesktopLauncher::BuildChromiumProxyArgs(
        chromiumProxyArgs, proxyType, proxyHost, proxyPort, hasProxyAuth, originalCmdLine);
    if (extra.empty()) return false;

    *outAugmented = InsertFlagsAfterArgv0(originalCmdLine, extra);
    return !outAugmented->empty() && (*outAugmented != originalCmdLine);
}

} // namespace codex_proxy
