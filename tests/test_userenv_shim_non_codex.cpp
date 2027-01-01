#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

int wmain(int argc, wchar_t** argv) {
    assert(argc == 2);
    const HMODULE shim = LoadLibraryW(argv[1]);
    assert(shim != nullptr);

    // 本测试程序输出名为 other_tool.exe，绝不能误加载 codex_proxy.dll。
    assert(GetModuleHandleW(L"codex_proxy.dll") == nullptr);

    using GetUserProfileDirectoryWFn = BOOL(WINAPI*)(HANDLE, LPWSTR, LPDWORD);
    const auto getProfileDir = reinterpret_cast<GetUserProfileDirectoryWFn>(
        GetProcAddress(shim, "GetUserProfileDirectoryW"));
    assert(getProfileDir != nullptr);

    HANDLE token = nullptr;
    assert(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != FALSE);
    wchar_t dir[MAX_PATH] = {};
    DWORD size = MAX_PATH;
    const BOOL ok = getProfileDir(token, dir, &size);
    CloseHandle(token);
    assert(ok != FALSE);
    assert(dir[0] != L'\0');

    // 调用系统导出后仍不应加载 codex_proxy.dll。
    assert(GetModuleHandleW(L"codex_proxy.dll") == nullptr);

    FreeLibrary(shim);
    return 0;
}
