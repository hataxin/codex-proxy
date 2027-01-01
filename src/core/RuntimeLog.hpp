#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace codex_proxy {

enum class LogSeverity : int {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3,
};

class RuntimeLog {
public:
    static std::string DirectoryPath() {
        return ResolveLogDirectory();
    }

    static bool IsLevelEnabled(LogSeverity level) {
        return static_cast<int>(level) >= Threshold().load(std::memory_order_relaxed);
    }

    static LogSeverity CurrentLevel() {
        return static_cast<LogSeverity>(Threshold().load(std::memory_order_relaxed));
    }

    static void SetLevel(LogSeverity level) {
        Threshold().store(static_cast<int>(level), std::memory_order_relaxed);
    }

    static bool ConfigureLevel(std::string_view text) {
        const auto parsed = ParseSeverity(text);
        if (!parsed.has_value()) return false;
        SetLevel(*parsed);
        return true;
    }

    static void Debug(std::string_view msg) { Emit(LogSeverity::Debug, "调试", msg); }
    static void Info(std::string_view msg)  { Emit(LogSeverity::Info,  "信息", msg); }
    static void Warn(std::string_view msg)  { Emit(LogSeverity::Warn,  "警告", msg); }
    static void Error(std::string_view msg) { Emit(LogSeverity::Error, "错误", msg); }

    // During process exit never wait for a mutex held by a terminated thread.
    static void EmitDetachInfo(std::string_view msg) {
        Emit(LogSeverity::Info, "信息", msg, true);
    }

    static std::string CurrentDllDirectory() {
        HMODULE mod = nullptr;
        if (!GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCSTR>(&CurrentDllDirectory),
                &mod)) {
            return {};
        }
        char buf[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameA(mod, buf, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) return {};
        std::string path(buf, len);
        const size_t sep = path.find_last_of("\\/");
        return sep == std::string::npos ? std::string{} : path.substr(0, sep);
    }

private:
    static constexpr ULONGLONG kMaxDailyFileBytes = 10ull * 1024ull * 1024ull;

    static std::atomic<int>& Threshold() {
        static std::atomic<int> s_threshold{static_cast<int>(LogSeverity::Info)};
        return s_threshold;
    }

    static std::optional<LogSeverity> ParseSeverity(std::string_view raw) {
        while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
        while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
        std::string norm;
        norm.reserve(raw.size());
        for (char ch : raw) {
            norm.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        }
        if (norm == "debug" || norm == "d" || norm == "trace" || norm == "verbose" || norm == "调试") {
            return LogSeverity::Debug;
        }
        if (norm == "info" || norm == "i" || norm == "信息") return LogSeverity::Info;
        if (norm == "warn" || norm == "warning" || norm == "w" || norm == "警告") return LogSeverity::Warn;
        if (norm == "error" || norm == "err" || norm == "e" || norm == "错误") return LogSeverity::Error;
        return std::nullopt;
    }

    struct MutexGuard {
        HANDLE handle;
        ~MutexGuard() { if (handle) ReleaseMutex(handle); }
    };

    static bool EnsureWritableDirectory(const std::string& dir) {
        if (dir.empty()) return false;
        const DWORD attr = GetFileAttributesA(dir.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return true;
        }
        return CreateDirectoryA(dir.c_str(), nullptr) != FALSE;
    }

    static const std::string& ResolveLogDirectory() {
        static const std::string dir = []() -> std::string {
            const auto dll = CurrentDllDirectory();
            if (!dll.empty() && EnsureWritableDirectory(dll + "\\logs")) return dll + "\\logs";
            char tmp[MAX_PATH];
            const DWORD n = GetTempPathA(MAX_PATH, tmp);
            if (n && n < MAX_PATH) {
                const auto fallback = std::string(tmp, n) + "codex-proxy-logs";
                if (EnsureWritableDirectory(fallback)) return fallback;
            }
            return {};
        }();
        return dir;
    }

    static void PrunePreviousDays(const std::string& activeFile) {
        const auto& dir = ResolveLogDirectory();
        const std::string glob = dir.empty() ? "proxy-*.log" : (dir + "\\proxy-*.log");
        WIN32_FIND_DATAA entry{};
        HANDLE finder = FindFirstFileA(glob.c_str(), &entry);
        if (finder != INVALID_HANDLE_VALUE) {
            do {
                if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                const std::string_view name(entry.cFileName);
                if (name.size() != 18 || name.substr(6, 8).find_first_not_of("0123456789") != name.npos) continue;
                const std::string candidate = dir.empty()
                    ? std::string(entry.cFileName)
                    : (dir + "\\" + entry.cFileName);
                if (candidate != activeFile) {
                    DeleteFileA(candidate.c_str());
                }
            } while (FindNextFileA(finder, &entry));
            FindClose(finder);
        }
    }

    // Keep an append-only handle. Each line is written immediately, under the
    // existing cross-process lock. Always consult the OS for size and deletion.
    struct DailyFile {
        HANDLE file = INVALID_HANDLE_VALUE;
        std::string path;
        unsigned day = 0;

        ~DailyFile() { Close(); }

        void Close() {
            if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            file = INVALID_HANDLE_VALUE;
        }

        bool Append(const SYSTEMTIME& now, const std::string& line, bool exiting) {
            const unsigned date = now.wYear * 10000u + now.wMonth * 100u + now.wDay;
            if (date != day) {
                Close();
                const auto& dir = ResolveLogDirectory();
                if (dir.empty()) return false;
                path = dir + "\\proxy-" + std::to_string(date) + ".log";
                day = date;
                if (!exiting) PrunePreviousDays(path);
            }
            constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            FILE_STANDARD_INFO info{};
            if (file != INVALID_HANDLE_VALUE && (!GetFileInformationByHandleEx(
                    file, FileStandardInfo, &info, sizeof(info)) || info.DeletePending || !info.NumberOfLinks))
                Close();
            if (file == INVALID_HANDLE_VALUE) {
                file = CreateFileA(path.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES, share, nullptr,
                                   OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (file == INVALID_HANDLE_VALUE) return false;
                if (!GetFileInformationByHandleEx(file, FileStandardInfo, &info, sizeof(info))) {
                    Close();
                    return false;
                }
            }
            if (!exiting && info.EndOfFile.QuadPart > 0 &&
                static_cast<ULONGLONG>(info.EndOfFile.QuadPart) + line.size() > kMaxDailyFileBytes) {
                HANDLE reset = CreateFileA(path.c_str(), GENERIC_WRITE, share, nullptr,
                                           TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (reset == INVALID_HANDLE_VALUE) return false;
                CloseHandle(reset);
            }
            DWORD written = 0;
            if (WriteFile(file, line.data(), static_cast<DWORD>(line.size()), &written, nullptr) &&
                written == line.size()) return true;
            Close();
            return false;
        }
    };

    static void Emit(LogSeverity level, const char* label, std::string_view message, bool exiting = false) {
        if (!IsLevelEnabled(level)) return;
        static HANDLE mutex = CreateMutexA(nullptr, FALSE, "Local\\CodexProxy_LogSink_Mutex");
        const DWORD wait = mutex ? WaitForSingleObject(mutex, exiting ? 0 : INFINITE) : WAIT_FAILED;
        MutexGuard guard{wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED ? mutex : nullptr};
        if (exiting && !guard.handle) {
            OutputDebugStringA((std::string(message) + "\n").c_str());
            return;
        }
        static std::mutex local;
        std::unique_lock<std::mutex> fallback;
        if (!guard.handle) fallback = std::unique_lock<std::mutex>(local);

        SYSTEMTIME now;
        GetLocalTime(&now);
        char prefix[96];
        std::snprintf(prefix, sizeof(prefix), "[%04d-%02d-%02d %02d:%02d:%02d] [p:%lu t:%lu] [%s] ",
                      now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                      GetCurrentProcessId(), GetCurrentThreadId(), label);
        std::string line(prefix);
        line.append(message).append("\r\n");
        static DailyFile log;
        if (!log.Append(now, line, exiting) && exiting) OutputDebugStringA(line.c_str());
    }
};

} // namespace codex_proxy
