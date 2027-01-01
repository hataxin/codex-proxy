#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>

namespace codex_proxy {

namespace fs_io {

inline std::string ReadTextFile(const std::wstring& path, DWORD maxBytes, bool* okOut = nullptr) {
    if (okOut) *okOut = false;
    constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    std::unique_ptr<void, decltype(&CloseHandle)> owner(file, CloseHandle);
    std::string content;
    char chunk[8192];
    DWORD n;
    while (ReadFile(file, chunk, sizeof(chunk), &n, nullptr)) {
        if (!n) {
            if (okOut) *okOut = true;
            return content;
        }
        if (n > maxBytes - content.size()) return {};
        content.append(chunk, n);
    }
    return {};
}

inline bool WriteTextAtomic(const std::wstring& path, std::string_view data) {
    const auto staging = path + L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." +
                         std::to_wstring(GetCurrentThreadId());
    HANDLE file = CreateFileW(staging.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    while (!data.empty()) {
        const DWORD size = static_cast<DWORD>((std::min<size_t>)(data.size(), 65536));
        DWORD n = 0;
        if (!WriteFile(file, data.data(), size, &n, nullptr) || !n) break;
        data.remove_prefix(n);
    }
    CloseHandle(file);
    constexpr DWORD flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    if (data.empty() && MoveFileExW(staging.c_str(), path.c_str(), flags)) return true;
    DeleteFileW(staging.c_str());
    return false;
}

} // namespace fs_io

class RuntimeState {
public:
    static constexpr const char* kStatusFileName = "load-status.json";

    static std::string CurrentModuleFingerprint() {
        HMODULE mod = nullptr;
        if (!GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCSTR>(&CurrentModuleFingerprint),
                &mod)) {
            return "unknown-module";
        }
        char path[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameA(mod, path, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) return "unknown-module";

        WIN32_FILE_ATTRIBUTE_DATA attr{};
        if (!GetFileAttributesExA(path, GetFileExInfoStandard, &attr)) {
            return std::string(path);
        }
        std::ostringstream oss;
        oss << path
            << "|size=" << attr.nFileSizeHigh << ':' << attr.nFileSizeLow
            << "|mtime=" << attr.ftLastWriteTime.dwHighDateTime << ':' << attr.ftLastWriteTime.dwLowDateTime;
        return oss.str();
    }

    static std::string FormatLoadStatusJson(
        const std::string& fingerprint,
        bool success,
        unsigned long pid,
        const std::string& processName,
        int64_t epochMs) {
        nlohmann::json doc = {
            {"v", 1},
            {"identity", fingerprint},
            {"success", success},
            {"pid", pid},
            {"process", processName},
            {"time", epochMs},
        };
        return doc.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
    }

    static bool MatchesPreviousSuccess(const std::string& existingJson, const std::string& fingerprint) {
        const auto parsed = nlohmann::json::parse(existingJson, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object()) return false;
        const auto version = parsed.find("v");
        const auto success = parsed.find("success");
        const auto identity = parsed.find("identity");
        if (version == parsed.end() || !version->is_number_integer() || *version != 1 ||
            success == parsed.end() || !success->is_boolean() || !success->get<bool>() ||
            identity == parsed.end() || !identity->is_string()) return false;
        // Compare the same JSON encoding used by FormatLoadStatusJson, including
        // its replacement of invalid UTF-8 in legacy Windows paths.
        return identity->dump() == nlohmann::json(fingerprint).dump(
            -1, ' ', false, nlohmann::json::error_handler_t::replace);
    }
};

} // namespace codex_proxy
