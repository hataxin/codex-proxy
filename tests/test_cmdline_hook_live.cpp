#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <fstream>
#include <string>

// 实机测试：以 ChatGPT.exe 进程名运行，动态加载真实编译的 codex_proxy.dll，
// 验证 GetCommandLineW / kernel32!GetCommandLineW / kernelbase!GetCommandLineW / GetCommandLineA
// 均被正确改写并把 --proxy-server 插在 --single-argument 之前。
int wmain(int argc, wchar_t** argv) {
    assert(argc >= 2);
    const std::wstring dllPath = argv[1];

    // 写入临时 config.json 并通过 CODEX_PROXY_CONFIG 传入
    wchar_t tempDir[MAX_PATH] = {};
    const DWORD tdLen = GetTempPathW(MAX_PATH, tempDir);
    assert(tdLen > 0 && tdLen < MAX_PATH);
    const std::wstring cfgPath = std::wstring(tempDir) + L"codex_proxy_cmdline_test_config.json";
    {
        std::ofstream out(cfgPath);
        assert(out.is_open());
        out << R"({
  "log_level": "info",
  "proxy": { "host": "127.0.0.1", "port": 7890, "type": "socks5" },
  "desktop": { "chromium_proxy_args": true },
  "ui": { "load_notify": "none" }
})";
    }
    assert(SetEnvironmentVariableW(L"CODEX_PROXY_CONFIG", cfgPath.c_str()) != FALSE);

    const HMODULE mod = LoadLibraryW(dllPath.c_str());
    assert(mod != nullptr);

    const std::wstring directW = GetCommandLineW();
    assert(directW.find(L"--proxy-server=socks5://127.0.0.1:7890") != std::wstring::npos);
    assert(directW.find(L"--proxy-bypass-list=\"localhost;127.0.0.1;[::1];<local>\"") != std::wstring::npos);
    assert(directW.find(L"--single-argument") != std::wstring::npos);
    assert(directW.find(L"--proxy-server=") < directW.find(L"--single-argument"));

    using GetCmdWFn = LPWSTR(WINAPI*)();
    const auto k32W = reinterpret_cast<GetCmdWFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetCommandLineW"));
    assert(k32W != nullptr);
    const std::wstring viaK32W = k32W();
    assert(viaK32W.find(L"--proxy-server=socks5://127.0.0.1:7890") != std::wstring::npos);

    const HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (kb != nullptr) {
        const auto kbW = reinterpret_cast<GetCmdWFn>(GetProcAddress(kb, "GetCommandLineW"));
        if (kbW != nullptr) {
            const std::wstring viaKbW = kbW();
            assert(viaKbW.find(L"--proxy-server=socks5://127.0.0.1:7890") != std::wstring::npos);
        }
    }

    const std::string directA = GetCommandLineA();
    assert(directA.find("--proxy-server=socks5://127.0.0.1:7890") != std::string::npos);

    FreeLibrary(mod);
    DeleteFileW(cfgPath.c_str());
    return 0;
}
