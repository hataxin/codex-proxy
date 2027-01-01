#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <array>
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

int wmain(int argc, wchar_t** argv) {
    assert(argc == 2);
    const HMODULE shim = LoadLibraryW(argv[1]);
    assert(shim != nullptr);

    // 本测试程序输出名为 codex.exe，装载 userenv.dll 垫片时应立即加载同目录的 codex_proxy.dll。
    assert(GetModuleHandleW(L"codex_proxy.dll") != nullptr);

    constexpr std::array<const char*, 8> requiredExports = {
        "GetUserProfileDirectoryW",
        "GetUserProfileDirectoryA",
        "CreateEnvironmentBlock",
        "DestroyEnvironmentBlock",
        "DeleteProfileW",
        "GetProfilesDirectoryW",
        "ExpandEnvironmentStringsForUserW",
        "GetProfileType",
    };
    for (const char* name : requiredExports) {
        assert(GetProcAddress(shim, name) != nullptr);
    }

    // 验证实际系统转发：调用 GetUserProfileDirectoryW 能正确取得当前用户主目录。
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

    // 验证 CreateEnvironmentBlock / DestroyEnvironmentBlock 转发正常。
    using CreateEnvFn = BOOL(WINAPI*)(LPVOID*, HANDLE, BOOL);
    using DestroyEnvFn = BOOL(WINAPI*)(LPVOID);
    const auto createEnv = reinterpret_cast<CreateEnvFn>(GetProcAddress(shim, "CreateEnvironmentBlock"));
    const auto destroyEnv = reinterpret_cast<DestroyEnvFn>(GetProcAddress(shim, "DestroyEnvironmentBlock"));
    assert(createEnv != nullptr && destroyEnv != nullptr);
    LPVOID env = nullptr;
    assert(createEnv(&env, nullptr, FALSE) != FALSE);
    assert(env != nullptr);
    assert(destroyEnv(env) != FALSE);

    FreeLibrary(shim);
    return 0;
}
