#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <mutex>
#include <string>

namespace {

HMODULE g_sysVersionDll = nullptr;
std::once_flag g_loadOnce;

HMODULE ResolveSystemVersionDll() {
    std::call_once(g_loadOnce, []() {
        wchar_t sysDir[MAX_PATH] = {};
        const UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
        if (len == 0 || len >= MAX_PATH) return;
        const std::wstring full = std::wstring(sysDir, len) + L"\\version.dll";
        g_sysVersionDll = LoadLibraryW(full.c_str());
    });
    return g_sysVersionDll;
}

template <typename Fn>
Fn ResolveExport(const char* name) {
    HMODULE mod = ResolveSystemVersionDll();
    return mod ? reinterpret_cast<Fn>(GetProcAddress(mod, name)) : nullptr;
}

} // namespace

namespace codex_proxy::version_shim {

bool Initialize() {
    return true;
}

void Shutdown() {
    if (g_sysVersionDll) {
        FreeLibrary(g_sysVersionDll);
        g_sysVersionDll = nullptr;
    }
}

} // namespace codex_proxy::version_shim

#define CODEX_FWD_VERSION(RET, NAME, DEFAULT_RET, PARAMS, ARGS) \
    extern "C" RET WINAPI CodexVer_##NAME PARAMS { \
        using Fn = RET (WINAPI *) PARAMS; \
        static Fn s_fn = nullptr; \
        if (!s_fn) s_fn = ResolveExport<Fn>(#NAME); \
        return s_fn ? s_fn ARGS : (DEFAULT_RET); \
    }

CODEX_FWD_VERSION(BOOL,  GetFileVersionInfoA,        FALSE, (LPCSTR a, DWORD b, DWORD c, LPVOID d), (a, b, c, d))
CODEX_FWD_VERSION(DWORD, GetFileVersionInfoByHandle, 0,     (DWORD a, HANDLE b, DWORD c, LPVOID d), (a, b, c, d))
CODEX_FWD_VERSION(BOOL,  GetFileVersionInfoExA,      FALSE, (DWORD a, LPCSTR b, DWORD c, DWORD d, LPVOID e), (a, b, c, d, e))
CODEX_FWD_VERSION(BOOL,  GetFileVersionInfoExW,      FALSE, (DWORD a, LPCWSTR b, DWORD c, DWORD d, LPVOID e), (a, b, c, d, e))
CODEX_FWD_VERSION(DWORD, GetFileVersionInfoSizeA,    0,     (LPCSTR a, LPDWORD b), (a, b))
CODEX_FWD_VERSION(DWORD, GetFileVersionInfoSizeExA,  0,     (DWORD a, LPCSTR b, LPDWORD c), (a, b, c))
CODEX_FWD_VERSION(DWORD, GetFileVersionInfoSizeExW,  0,     (DWORD a, LPCWSTR b, LPDWORD c), (a, b, c))
CODEX_FWD_VERSION(DWORD, GetFileVersionInfoSizeW,    0,     (LPCWSTR a, LPDWORD b), (a, b))
CODEX_FWD_VERSION(BOOL,  GetFileVersionInfoW,        FALSE, (LPCWSTR a, DWORD b, DWORD c, LPVOID d), (a, b, c, d))
CODEX_FWD_VERSION(DWORD, VerFindFileA,               0,     (DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPSTR e, PUINT f, LPSTR g, PUINT h), (a, b, c, d, e, f, g, h))
CODEX_FWD_VERSION(DWORD, VerFindFileW,               0,     (DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPWSTR e, PUINT f, LPWSTR g, PUINT h), (a, b, c, d, e, f, g, h))
CODEX_FWD_VERSION(DWORD, VerInstallFileA,            0,     (DWORD a, LPCSTR b, LPCSTR c, LPCSTR d, LPCSTR e, LPCSTR f, LPSTR g, PUINT h), (a, b, c, d, e, f, g, h))
CODEX_FWD_VERSION(DWORD, VerInstallFileW,            0,     (DWORD a, LPCWSTR b, LPCWSTR c, LPCWSTR d, LPCWSTR e, LPCWSTR f, LPWSTR g, PUINT h), (a, b, c, d, e, f, g, h))
CODEX_FWD_VERSION(DWORD, VerLanguageNameA,           0,     (DWORD a, LPSTR b, DWORD c), (a, b, c))
CODEX_FWD_VERSION(DWORD, VerLanguageNameW,           0,     (DWORD a, LPWSTR b, DWORD c), (a, b, c))
CODEX_FWD_VERSION(BOOL,  VerQueryValueA,             FALSE, (LPCVOID a, LPCSTR b, LPVOID* c, PUINT d), (a, b, c, d))
CODEX_FWD_VERSION(BOOL,  VerQueryValueW,             FALSE, (LPCVOID a, LPCWSTR b, LPVOID* c, PUINT d), (a, b, c, d))

#undef CODEX_FWD_VERSION
