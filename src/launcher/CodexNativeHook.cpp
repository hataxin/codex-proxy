// ============================================================================
// CodexNativeHook.cpp
// 基于 Windows 官方 IPackageDebugSettings::EnableDebugging 的原生 MSIX 快捷方式挂钩
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <appmodel.h>
#include <shellapi.h>
#include <shobjidl_core.h>
#include <tlhelp32.h>

#include <algorithm>
#include <sstream>
#include <string>
#include <vector>

#include "../core/RuntimeLog.hpp"
#include "../inject/RemoteDllLoader.hpp"
#include "CodexNativeHookLogic.hpp"
#include "WinLauncherUtil.hpp"

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

namespace {

using namespace WinLauncher;

constexpr wchar_t kDefaultPackageFamily[] = L"OpenAI.Codex_2p2nqsd0c76g0";
constexpr wchar_t kStateFileName[] = L"native_hook_package.txt";

std::string FormatHresult(HRESULT hr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << static_cast<unsigned long>(hr);
    return oss.str();
}

// 枚举 OpenAI.Codex 包族下所有已安装版本（商店分阶段更新期间可能短暂存在多个 PackageFullName）。
std::vector<std::wstring> DetectInstalledCodexPackages() {
    std::vector<std::wstring> result;
    UINT32 count = 0;
    UINT32 bufferLength = 0;
    LONG rc = GetPackagesByPackageFamily(kDefaultPackageFamily, &count, nullptr, &bufferLength, nullptr);
    if (rc != ERROR_INSUFFICIENT_BUFFER || count == 0 || bufferLength == 0) {
        return result;
    }
    std::vector<PWSTR> fullNames(count, nullptr);
    std::vector<wchar_t> buffer(bufferLength, L'\0');
    rc = GetPackagesByPackageFamily(kDefaultPackageFamily, &count, fullNames.data(), &bufferLength, buffer.data());
    if (rc != ERROR_SUCCESS) return result;
    for (UINT32 i = 0; i < count; ++i) {
        if (fullNames[i] && *fullNames[i]) {
            result.emplace_back(fullNames[i]);
        }
    }
    return result;
}

std::wstring DetectPrimaryCodexPackage() {
    const auto pkgs = DetectInstalledCodexPackages();
    return pkgs.empty() ? L"" : pkgs.front();
}

void ResumeTargetThreads(uint32_t pid, uint32_t tid) {
    if (tid != 0) {
        HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, tid);
        if (hThread != nullptr) {
            const DWORD prev = ResumeThread(hThread);
            if (prev == static_cast<DWORD>(-1)) {
                codex_proxy::RuntimeLog::Error("[原生挂钩] ResumeThread 失败: tid=" + std::to_string(tid) +
                                    ", err=" + std::to_string(GetLastError()));
            } else {
                codex_proxy::RuntimeLog::Info("[原生挂钩] 已恢复主线程: pid=" + std::to_string(pid) +
                                   ", tid=" + std::to_string(tid) +
                                   ", prev_suspend=" + std::to_string(prev));
            }
            CloseHandle(hThread);
            return;
        }
        codex_proxy::RuntimeLog::Warn("[原生挂钩] OpenThread 失败，尝试枚举进程线程恢复: tid=" + std::to_string(tid) +
                           ", err=" + std::to_string(GetLastError()));
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hThread != nullptr) {
                    ResumeThread(hThread);
                    CloseHandle(hThread);
                }
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

int HandleAttach(uint32_t pid, uint32_t tid, const std::wstring& selfDir) {
    codex_proxy::RuntimeLog::Info("[原生挂钩] 收到系统激活回调: pid=" + std::to_string(pid) +
                       ", tid=" + std::to_string(tid));
    if (pid == 0) {
        codex_proxy::RuntimeLog::Error("[原生挂钩] --attach 缺少有效 -p <PID>, raw_cmd=" +
                            WideToUtf8(GetCommandLineW() ? GetCommandLineW() : L""));
        return CodexNativeHook::kUsage;
    }

    const std::wstring parentDir = GetParentDir(selfDir);
    const std::wstring dllPath = FindProxyDllInDirs({
        selfDir, JoinPath(selfDir, L"desktop"), JoinPath(parentDir, L"desktop"), parentDir
    });
    bool injected = false;

    if (dllPath.empty()) {
        codex_proxy::RuntimeLog::Error("[原生挂钩] 未找到 codex_proxy.dll，将直接放行目标进程避免启动卡死");
    } else {
        const DWORD access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                             PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
        HANDLE hProcess = OpenProcess(access, FALSE, pid);
        if (hProcess == nullptr) {
            codex_proxy::RuntimeLog::Error("[原生挂钩] OpenProcess 失败: pid=" + std::to_string(pid) +
                                ", err=" + std::to_string(GetLastError()));
        } else {
            std::string reason;
            injected = codex_proxy::RemoteDllLoader::Inject(hProcess, dllPath, &reason);
            if (injected) {
                codex_proxy::RuntimeLog::Info("[原生挂钩] 已注入原生启动的 MSIX 进程: pid=" + std::to_string(pid) +
                                   ", tid=" + std::to_string(tid) + ", dll=" + WideToUtf8(dllPath));
            } else {
                codex_proxy::RuntimeLog::Error("[原生挂钩] 注入失败（仍恢复线程防止应用卡死）: pid=" + std::to_string(pid) +
                                    ", reason=" + reason);
            }
            CloseHandle(hProcess);
        }
    }

    // 无论注入是否成功都必须恢复主线程，否则 Windows 原生快捷方式将留下永久挂起的僵尸进程。
    ResumeTargetThreads(pid, tid);
    return injected ? CodexNativeHook::kOk : CodexNativeHook::kInjectFailed;
}

HRESULT SetPackageDebugging(const std::wstring& pkgFullName, bool enable,
                            const std::wstring& debuggerCmd, const std::vector<wchar_t>& envBlock) {
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool didInit = SUCCEEDED(hrInit);
    if (FAILED(hrInit) && hrInit != RPC_E_CHANGED_MODE) {
        return hrInit;
    }

    IPackageDebugSettings* pds = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_PackageDebugSettings, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&pds));
    if (SUCCEEDED(hr) && pds != nullptr) {
        if (enable) {
            PZZWSTR envPtr = envBlock.empty() ? nullptr : const_cast<PZZWSTR>(envBlock.data());
            hr = pds->EnableDebugging(pkgFullName.c_str(), debuggerCmd.c_str(), envPtr);
        } else {
            hr = pds->DisableDebugging(pkgFullName.c_str());
        }
        pds->Release();
    }

    if (didInit) CoUninitialize();
    return hr;
}

void ShowInfoBoxIfNeeded(bool silent, bool isError, const std::wstring& msg) {
    if (silent) return;
    MessageBoxW(nullptr, msg.c_str(), L"Codex-Proxy 原生快捷方式挂钩",
                (isError ? MB_ICONERROR : MB_ICONINFORMATION) | MB_OK);
}

int HandleEnable(const std::wstring& explicitPkg, const std::wstring& selfExe, const std::wstring& selfDir, bool silent) {
    const std::wstring pkg = explicitPkg.empty() ? DetectPrimaryCodexPackage() : explicitPkg;
    if (pkg.empty()) {
        codex_proxy::RuntimeLog::Error("[原生挂钩] 未检测到已安装的 OpenAI.Codex MSIX 包");
        ShowInfoBoxIfNeeded(silent, true, L"未检测到已安装的 OpenAI.Codex (Microsoft Store / MSIX) 应用。");
        return CodexNativeHook::kPackageNotFound;
    }

    const std::wstring parentDir = GetParentDir(selfDir);
    const std::wstring dllPath = FindProxyDllInDirs({
        selfDir, JoinPath(selfDir, L"desktop"), JoinPath(parentDir, L"desktop"), parentDir
    });
    if (dllPath.empty()) {
        codex_proxy::RuntimeLog::Error("[原生挂钩] 未找到 codex_proxy.dll: " + WideToUtf8(selfDir));
        ShowInfoBoxIfNeeded(silent, true, L"未找到 codex_proxy.dll，请确认 CodexNativeHook.exe 与 codex_proxy.dll 位于同一目录。");
        return CodexNativeHook::kDllMissing;
    }

    const std::wstring configPath = FindConfigInDirs({ GetParentDir(dllPath), selfDir, parentDir });
    const std::wstring debuggerCmd = CodexNativeHook::BuildDebuggerCommandLine(selfExe);
    const std::vector<wchar_t> envBlock = CodexNativeHook::BuildPackageEnvironmentBlock(configPath);

    const std::wstring stateFile = JoinPath(selfDir, kStateFileName);
    const std::wstring oldPkg = FileExists(stateFile) ? ReadFirstLineUtf8(stateFile) : L"";
    if (!oldPkg.empty() && oldPkg != pkg) {
        (void)SetPackageDebugging(oldPkg, false, L"", {});
    }

    const HRESULT hr = SetPackageDebugging(pkg, true, debuggerCmd, envBlock);
    if (FAILED(hr)) {
        codex_proxy::RuntimeLog::Error("[原生挂钩] EnableDebugging 失败: pkg=" + WideToUtf8(pkg) +
                            ", hr=" + FormatHresult(hr));
        if (hr == E_ACCESSDENIED) {
            ShowInfoBoxIfNeeded(silent, true,
                L"注册 MSIX 原生快捷方式挂钩需要管理员权限 (E_ACCESSDENIED)。\n\n请以管理员身份运行 setup.bat 或 doctor.ps1 -Action EnableNativeHook。");
            return CodexNativeHook::kAccessDenied;
        }
        ShowInfoBoxIfNeeded(silent, true,
            L"注册 MSIX 原生快捷方式挂钩失败，HRESULT=" + Utf8ToWide(FormatHresult(hr)));
        return CodexNativeHook::kComFailed;
    }

    WriteTextUtf8(stateFile, pkg);
    codex_proxy::RuntimeLog::Info("[原生挂钩] 已启用原生快捷方式挂钩: pkg=" + WideToUtf8(pkg) +
                       ", debugger=" + WideToUtf8(debuggerCmd) +
                       (configPath.empty() ? "" : (", config=" + WideToUtf8(configPath))));
    ShowInfoBoxIfNeeded(silent, false,
        L"已启用 Codex Desktop 原生快捷方式挂钩！\n\n现在直接点击开始菜单、任务栏图标或 codex:// 链接即可自动走代理。\n\n包名: " + pkg);
    return CodexNativeHook::kOk;
}

int HandleDisable(const std::wstring& explicitPkg, const std::wstring& selfDir, bool silent) {
    const std::wstring stateFile = JoinPath(selfDir, kStateFileName);
    const std::wstring savedPkg = FileExists(stateFile) ? ReadFirstLineUtf8(stateFile) : L"";

    std::vector<std::wstring> targets;
    auto addUnique = [&targets](const std::wstring& p) {
        if (p.empty()) return;
        if (std::find(targets.begin(), targets.end(), p) == targets.end()) {
            targets.push_back(p);
        }
    };

    if (!explicitPkg.empty()) {
        addUnique(explicitPkg);
    } else {
        for (const auto& p : DetectInstalledCodexPackages()) addUnique(p);
    }
    addUnique(savedPkg);

    if (targets.empty()) {
        DeleteFileW(stateFile.c_str());
        ShowInfoBoxIfNeeded(silent, false, L"未检测到已注册或已安装的 OpenAI.Codex MSIX 包。");
        return CodexNativeHook::kOk;
    }

    HRESULT lastHr = S_OK;
    for (const auto& pkg : targets) {
        const HRESULT hr = SetPackageDebugging(pkg, false, L"", {});
        if (FAILED(hr)) {
            lastHr = hr;
            codex_proxy::RuntimeLog::Warn("[原生挂钩] DisableDebugging 返回错误: pkg=" + WideToUtf8(pkg) +
                               ", hr=" + FormatHresult(hr));
        } else {
            codex_proxy::RuntimeLog::Info("[原生挂钩] 已取消原生快捷方式挂钩: pkg=" + WideToUtf8(pkg));
        }
    }

    if (lastHr == E_ACCESSDENIED) {
        ShowInfoBoxIfNeeded(silent, true, L"关闭原生挂钩需要管理员权限 (E_ACCESSDENIED)。");
        return CodexNativeHook::kAccessDenied;
    }
    DeleteFileW(stateFile.c_str());
    ShowInfoBoxIfNeeded(silent, false, L"已关闭 Codex Desktop 原生快捷方式挂钩，恢复系统默认启动行为。");
    return SUCCEEDED(lastHr) ? CodexNativeHook::kOk : CodexNativeHook::kComFailed;
}

int HandleSync(const std::wstring& selfExe, const std::wstring& selfDir, bool silent) {
    const std::wstring stateFile = JoinPath(selfDir, kStateFileName);
    if (!FileExists(stateFile)) return CodexNativeHook::kOk;
    const std::wstring savedPkg = ReadFirstLineUtf8(stateFile);
    const std::wstring currentPkg = DetectPrimaryCodexPackage();

    // Windows 重启会清空 IPackageDebugSettings::EnableDebugging 内存状态，
    // 因此即使包版本未变，登录同步也必须重新调用 EnableDebugging 恢复挂钩。
    const auto action = CodexNativeHook::PlanSyncAction(savedPkg, currentPkg);
    if (action != CodexNativeHook::SyncAction::ReapplyCurrent) {
        return CodexNativeHook::kOk;
    }

    if (currentPkg != savedPkg) {
        codex_proxy::RuntimeLog::Info("[原生挂钩] 检测到 OpenAI.Codex 版本变化: " + WideToUtf8(savedPkg) +
                           " -> " + WideToUtf8(currentPkg) + "，正在重新注册挂钩");
    } else {
        codex_proxy::RuntimeLog::Info("[原生挂钩] 检测到登录/手动同步，正在为当前版本重新注册挂钩: " +
                           WideToUtf8(currentPkg));
    }

    constexpr int kMaxAttempts = 5;
    constexpr DWORD kRetryDelayMs = 1500;
    int rc = CodexNativeHook::kComFailed;
    for (int attempt = 1; attempt <= kMaxAttempts; ++attempt) {
        rc = HandleEnable(currentPkg, selfExe, selfDir, silent);
        if (!CodexNativeHook::ShouldRetryEnableExitCode(rc) || attempt == kMaxAttempts) {
            break;
        }
        codex_proxy::RuntimeLog::Warn("[原生挂钩] 同步重试 (" + std::to_string(attempt) + "/" +
                           std::to_string(kMaxAttempts) + "): 等待 Windows AppX 服务就绪...");
        Sleep(kRetryDelayMs);
    }
    return rc;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::wstring> args;
    if (argv != nullptr) {
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        LocalFree(argv);
    }

    const std::wstring selfExe = GetSelfExePath();
    const std::wstring selfDir = GetParentDir(selfExe);
    const CodexNativeHook::ParsedArgs parsed = CodexNativeHook::ParseArgs(args);

    switch (parsed.mode) {
        case CodexNativeHook::Mode::Attach:
            return HandleAttach(parsed.pid, parsed.tid, selfDir);
        case CodexNativeHook::Mode::Enable:
            return HandleEnable(parsed.packageFullName, selfExe, selfDir, parsed.silent);
        case CodexNativeHook::Mode::Disable:
            return HandleDisable(parsed.packageFullName, selfDir, parsed.silent);
        case CodexNativeHook::Mode::Sync:
            return HandleSync(selfExe, selfDir, parsed.silent);
        case CodexNativeHook::Mode::Status: {
            const std::wstring stateFile = JoinPath(selfDir, kStateFileName);
            const std::wstring saved = FileExists(stateFile) ? ReadFirstLineUtf8(stateFile) : L"";
            const std::wstring installed = DetectPrimaryCodexPackage();
            const bool active = !saved.empty() && saved == installed;
            ShowInfoBoxIfNeeded(parsed.silent, false,
                active ? (L"原生快捷方式挂钩状态：已启用\n包名: " + installed)
                       : (L"原生快捷方式挂钩状态：未启用或需要同步\n当前包: " + (installed.empty() ? L"(未安装)" : installed) +
                          L"\n已记录包: " + (saved.empty() ? L"(无)" : saved)));
            return active ? CodexNativeHook::kOk : CodexNativeHook::kPackageNotFound;
        }
        default:
            ShowInfoBoxIfNeeded(parsed.silent, false,
                L"CodexNativeHook.exe 用法：\n"
                L"  --enable   启用原生 MSIX 快捷方式自动代理挂钩\n"
                L"  --disable  关闭并恢复系统原生启动\n"
                L"  --sync     检测 Codex 更新并自动同步挂钩\n"
                L"  --status   查看当前挂钩状态");
            return CodexNativeHook::kUsage;
    }
}
