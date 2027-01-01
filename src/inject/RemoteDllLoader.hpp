#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <string>

#include "../core/RuntimeLog.hpp"

namespace codex_proxy {

class RemoteDllLoader {
public:
    static bool Inject(HANDLE processHandle, const std::wstring& dllFullPath, std::string* errorOut = nullptr) {
        auto fail = [&](const std::string& reason) {
            if (errorOut) *errorOut = reason;
            return false;
        };

        const SIZE_T bytes = (dllFullPath.size() + 1) * sizeof(wchar_t);
        LPVOID remoteBuf = VirtualAllocEx(processHandle, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!remoteBuf) {
            const DWORD err = GetLastError();
            RuntimeLog::Error("RemoteDllLoader: VirtualAllocEx 失败, err=" + std::to_string(err));
            return fail("VirtualAllocEx err=" + std::to_string(err));
        }

        bool keepRemoteMem = false;
        struct RemoteMemGuard {
            HANDLE proc;
            LPVOID ptr;
            bool& keep;
            ~RemoteMemGuard() {
                if (!keep && ptr) VirtualFreeEx(proc, ptr, 0, MEM_RELEASE);
            }
        } memGuard{processHandle, remoteBuf, keepRemoteMem};

        if (!WriteProcessMemory(processHandle, remoteBuf, dllFullPath.c_str(), bytes, nullptr)) {
            const DWORD err = GetLastError();
            RuntimeLog::Error("RemoteDllLoader: WriteProcessMemory 失败, err=" + std::to_string(err));
            return fail("WriteProcessMemory err=" + std::to_string(err));
        }

        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        auto loadLibProc = k32 ? reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryW")) : nullptr;
        if (!loadLibProc) {
            const DWORD err = GetLastError();
            RuntimeLog::Error("RemoteDllLoader: 无法解析 kernel32!LoadLibraryW, err=" + std::to_string(err));
            return fail("LoadLibraryW resolve err=" + std::to_string(err));
        }

        HANDLE thread = CreateRemoteThread(processHandle, nullptr, 0, loadLibProc, remoteBuf, 0, nullptr);
        if (!thread) {
            const DWORD err = GetLastError();
            RuntimeLog::Error("RemoteDllLoader: CreateRemoteThread 失败, err=" + std::to_string(err));
            return fail("CreateRemoteThread err=" + std::to_string(err));
        }

        const DWORD waitState = WaitForSingleObject(thread, 5000);
        DWORD exitCode = 0;
        bool loaded = false;
        if (waitState == WAIT_OBJECT_0) {
            if (GetExitCodeThread(thread, &exitCode)) {
                loaded = (exitCode != 0 && exitCode != STILL_ACTIVE);
                if (!loaded) fail("LoadLibraryW returned 0");
            } else {
                const DWORD err = GetLastError();
                fail("GetExitCodeThread err=" + std::to_string(err));
            }
        } else if (waitState == WAIT_TIMEOUT) {
            // Preserve remote string buffer if loader thread is still executing to avoid UAF.
            keepRemoteMem = true;
            RuntimeLog::Warn("RemoteDllLoader: 远程加载超时(5000ms)，保留路径缓冲防 UAF");
            fail("WaitForSingleObject timeout");
        } else {
            const DWORD err = GetLastError();
            RuntimeLog::Error("RemoteDllLoader: WaitForSingleObject 异常, rc=" + std::to_string(waitState));
            fail("WaitForSingleObject rc=" + std::to_string(waitState) + " err=" + std::to_string(err));
        }

        CloseHandle(thread);
        if (loaded) {
            if (errorOut) errorOut->clear();
            RuntimeLog::Info("RemoteDllLoader: 子进程注入成功");
            return true;
        }
        return false;
    }

    static std::wstring CurrentDllPath() {
        HMODULE mod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&CurrentDllPath),
                &mod) ||
            !mod) {
            return {};
        }
        wchar_t buf[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameW(mod, buf, MAX_PATH);
        return (len > 0 && len < MAX_PATH) ? std::wstring(buf, len) : std::wstring{};
    }
};

} // namespace codex_proxy
