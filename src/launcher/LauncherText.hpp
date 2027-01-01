#pragma once

#include <cwctype>
#include <string>
#include <string_view>

namespace codex_proxy::launcher {

inline std::wstring ToLowerCopy(std::wstring s) {
    for (auto& ch : s) ch = static_cast<wchar_t>(std::towlower(ch));
    return s;
}

inline std::wstring QuoteIfNeeded(const std::wstring& path) {
    if (path.empty()) return L"\"\"";
    if (path.front() == L'"' && path.back() == L'"') return path;
    return path.find_first_of(L" \t") == path.npos ? path : L"\"" + path + L"\"";
}

// argv[0] uses different quoting rules from the remaining arguments.
// Keep the original offsets so the caller can preserve all user whitespace.
inline size_t FirstTokenEnd(std::wstring_view line) {
    const auto start = line.find_first_not_of(L" \t");
    if (start == line.npos) return 0;
    const bool quoted = line[start] == L'"';
    const auto end = quoted ? line.find(L'"', start + 1) : line.find_first_of(L" \t", start);
    return end == line.npos ? line.size() : end + quoted;
}

} // namespace codex_proxy::launcher
