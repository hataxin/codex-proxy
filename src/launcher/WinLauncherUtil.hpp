#pragma once

// 启动器与包装器共用 Win32 基础工具（CodexLauncher / CodexNativeHook / CodexProxyCli 共享），
// 消除跨可执行文件的重复实现并统一 UTF-8 BOM、长路径与目录解析行为。

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <string>
#include <vector>

namespace WinLauncher {

inline std::string WideToUtf8(const std::wstring& text) {
    if (text.empty()) return "";
    const int size = WideCharToMultiByte(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return "";
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &out[0], size, nullptr, nullptr);
    return out;
}

inline std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return L"";
    const int size = MultiByteToWideChar(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return L"";
    std::wstring out(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &out[0], size);
    return out;
}

inline std::wstring GetSelfExePath() {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD len = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (len == 0 || len >= buffer.size()) return L"";
    return std::wstring(buffer.data(), len);
}

inline std::wstring GetParentDir(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"" : path.substr(0, pos);
}

inline std::wstring JoinPath(const std::wstring& base, const std::wstring& sub) {
    if (base.empty()) return sub;
    if (base.back() == L'\\' || base.back() == L'/') return base + sub;
    return base + L"\\" + sub;
}

inline bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool DirExists(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attr = GetFileAttributesW(path.c_str());
    return (attr != INVALID_FILE_ATTRIBUTES) && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

inline std::wstring GetEnvVar(const wchar_t* name) {
    std::vector<wchar_t> buffer(4096, L'\0');
    const DWORD len = GetEnvironmentVariableW(name, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (len == 0 || len >= buffer.size()) return L"";
    return std::wstring(buffer.data(), len);
}

inline std::wstring TrimPathLine(const std::wstring& str) {
    const size_t first = str.find_first_not_of(L" \t\r\n\"");
    if (first == std::wstring::npos) return L"";
    const size_t last = str.find_last_not_of(L" \t\r\n\"");
    return str.substr(first, last - first + 1);
}

inline std::wstring ReadFirstLineUtf8(const std::wstring& filePath) {
    HANDLE hFile = CreateFileW(
        filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return L"";

    char buf[4096] = {};
    DWORD bytesRead = 0;
    ReadFile(hFile, buf, sizeof(buf) - 1, &bytesRead, nullptr);
    CloseHandle(hFile);
    if (bytesRead == 0) return L"";

    const char* start = buf;
    if (bytesRead >= 3 &&
        static_cast<unsigned char>(buf[0]) == 0xEF &&
        static_cast<unsigned char>(buf[1]) == 0xBB &&
        static_cast<unsigned char>(buf[2]) == 0xBF) {
        start += 3;
    }

    std::string raw(start);
    const size_t nl = raw.find_first_of("\r\n");
    if (nl != std::string::npos) raw = raw.substr(0, nl);
    return TrimPathLine(Utf8ToWide(raw));
}

inline bool WriteTextUtf8(const std::wstring& filePath, const std::wstring& content) {
    const std::string u8 = WideToUtf8(content);
    HANDLE hFile = CreateFileW(
        filePath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = u8.empty() ? TRUE : WriteFile(hFile, u8.data(), static_cast<DWORD>(u8.size()), &written, nullptr);
    CloseHandle(hFile);
    return ok != FALSE && written == u8.size();
}

inline std::wstring FindProxyDllInDirs(const std::vector<std::wstring>& dirs) {
    for (const auto& dir : dirs) {
        if (dir.empty()) continue;
        for (const wchar_t* name : { L"codex_proxy.dll", L"version.dll" }) {
            const std::wstring candidate = JoinPath(dir, name);
            if (FileExists(candidate)) return candidate;
        }
    }
    return L"";
}

inline std::wstring FindConfigInDirs(const std::vector<std::wstring>& dirs) {
    for (const auto& dir : dirs) {
        if (dir.empty()) continue;
        const std::wstring candidate = JoinPath(dir, L"config.json");
        if (FileExists(candidate)) return candidate;
    }
    return L"";
}

}  // namespace WinLauncher
