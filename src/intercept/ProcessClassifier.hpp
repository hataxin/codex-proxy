#pragma once

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>

namespace codex_proxy {

inline std::string AsciiLower(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

inline std::string_view TrimSpaces(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return sv;
}

inline std::string StripQuotes(std::string_view sv) {
    sv = TrimSpaces(sv);
    if (sv.size() >= 2 && sv.front() == '"' && sv.back() == '"') {
        sv = TrimSpaces(sv.substr(1, sv.size() - 2));
    }
    return std::string(sv);
}

inline std::string ExtractProcessLeaf(std::string_view pathLike) {
    std::string clean = StripQuotes(pathLike);
    const size_t sep = clean.find_last_of("\\/");
    if (sep != std::string::npos) {
        clean = clean.substr(sep + 1);
    }
    return StripQuotes(clean);
}

inline std::string ExtractCommandExecutable(std::string_view cmdLine) {
    std::string clean = StripQuotes(cmdLine);
    if (clean.empty()) return {};
    if (clean.front() == '"') {
        const size_t close = clean.find('"', 1);
        if (close != std::string::npos) {
            return clean.substr(1, close - 1);
        }
    }
    const std::string lower = AsciiLower(clean);
    const size_t exePos = lower.find(".exe");
    if (exePos != std::string::npos) {
        return clean.substr(0, exePos + 4);
    }
    const size_t space = clean.find(' ');
    return space == std::string::npos ? clean : clean.substr(0, space);
}

inline std::string ResolveChildExecutableNameA(const char* appName, const char* cmdLine) {
    std::string token;
    if (appName && *appName) {
        token = appName;
    } else if (cmdLine && *cmdLine) {
        token = ExtractCommandExecutable(cmdLine);
    }
    std::string leaf = ExtractProcessLeaf(token);
    return leaf.empty() ? std::string("Unknown") : leaf;
}

inline bool IsCodexDesktopExecutable(std::string_view name) {
    const std::string lower = AsciiLower(name);
    return lower == "chatgpt.exe" ||
           lower == "chatgpt-desktop.exe" ||
           lower == "codex desktop.exe";
}

inline bool IsCodexCliExecutable(std::string_view name) {
    const std::string lower = AsciiLower(name);
    if (lower == "codex.exe" || lower == "codex" ||
        lower == "codex-cli.exe" || lower == "codex-cli" ||
        lower == "codex-acp.exe" || lower == "codex-acp") {
        return true;
    }
    if (lower.rfind("codex-", 0) == 0) {
        return lower.find("windows") != std::string::npos ||
               lower.find("win32") != std::string::npos ||
               lower.find("win64") != std::string::npos;
    }
    return false;
}

inline bool IsCodexDesktopNetworkChild(std::string_view name) {
    const std::string lower = AsciiLower(name);
    return IsCodexCliExecutable(lower) ||
           lower == "codex-code-mode-host.exe" || lower == "codex-code-mode-host" ||
           lower == "codex-chrome-native-host.exe" || lower == "codex-chrome-native-host" ||
           lower == "skydive.exe" || lower == "skydive";
}

} // namespace codex_proxy
