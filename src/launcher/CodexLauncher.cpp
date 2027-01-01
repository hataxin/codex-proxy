// ============================================================================
// CodexLauncher.cpp
// 专为 Codex-Proxy 设计的零黑框、原生 Win32 GUI 启动器（同时兼容 MSIX 与非 MSIX 桌面端）
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#include <fstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "../core/RuntimeLog.hpp"
#include "../inject/RemoteDllLoader.hpp"
#include "CodexLauncherLogic.hpp"
#include "WinLauncherUtil.hpp"

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "user32.lib")

namespace {

using namespace WinLauncher;

enum class AppLang { Zh, En };

AppLang DetectAppLang() {
    return (PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE) ? AppLang::Zh : AppLang::En;
}

const wchar_t* MsgTitle(AppLang lang) {
    return lang == AppLang::Zh ? L"Codex-Proxy 桌面启动器" : L"Codex-Proxy Desktop Launcher";
}

std::wstring FindAppExeInDir(const std::wstring& dir) {
    if (!DirExists(dir)) return L"";
    for (const wchar_t* name : { L"ChatGPT.exe", L"Codex.exe", L"chatgpt-desktop.exe" }) {
        const std::wstring candidate = JoinPath(dir, name);
        if (FileExists(candidate)) return candidate;
    }
    const std::wstring nestedApp = JoinPath(dir, L"app");
    if (DirExists(nestedApp)) {
        for (const wchar_t* name : { L"ChatGPT.exe", L"Codex.exe" }) {
            const std::wstring candidate = JoinPath(nestedApp, name);
            if (FileExists(candidate)) return candidate;
        }
    }
    return L"";
}

// 自动查找 MSIX OpenAI.Codex 的 AppExecutionAlias（chatgpt-desktop.exe），版本升级不改变路径。
std::wstring DetectMsixCodexAlias() {
    const std::wstring localAppData = GetEnvVar(L"LOCALAPPDATA");
    if (localAppData.empty()) return L"";
    const std::wstring winApps = JoinPath(localAppData, L"Microsoft\\WindowsApps");
    if (!DirExists(winApps)) return L"";

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(JoinPath(winApps, L"OpenAI.Codex_*").c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        std::wstring found;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                const std::wstring alias = JoinPath(JoinPath(winApps, fd.cFileName), L"chatgpt-desktop.exe");
                if (FileExists(alias)) {
                    found = alias;
                    break;
                }
            }
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
        if (!found.empty()) return found;
    }

    const std::wstring rootAlias = JoinPath(winApps, L"chatgpt-desktop.exe");
    return FileExists(rootAlias) ? rootAlias : L"";
}

std::wstring DetectCodexDesktopExe(const std::wstring& rootDir, AppLang lang) {
    const std::wstring appPathFile = JoinPath(rootDir, L"app_path.txt");
    if (FileExists(appPathFile)) {
        const std::wstring saved = ReadFirstLineUtf8(appPathFile);
        if (FileExists(saved)) return saved;
        const std::wstring fromDir = FindAppExeInDir(saved);
        if (!fromDir.empty()) return fromDir;
    }

    const std::wstring msixAlias = DetectMsixCodexAlias();
    if (!msixAlias.empty()) return msixAlias;

    const std::wstring localAppData = GetEnvVar(L"LOCALAPPDATA");
    const std::wstring progFiles = GetEnvVar(L"ProgramFiles");
    for (const auto& dir : {
             JoinPath(localAppData, L"Programs\\Codex"),
             JoinPath(localAppData, L"Programs\\ChatGPT"),
             JoinPath(localAppData, L"Codex"),
             JoinPath(progFiles, L"Codex"),
             JoinPath(progFiles, L"OpenAI\\Codex"),
         }) {
        const std::wstring exe = FindAppExeInDir(dir);
        if (!exe.empty()) return exe;
    }

    wchar_t filePath[MAX_PATH] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFilter =
        L"Codex Desktop (chatgpt-desktop.exe; ChatGPT.exe; Codex.exe)\0"
        L"chatgpt-desktop.exe;ChatGPT.exe;Codex.exe\0*.exe\0*.exe\0";
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = (lang == AppLang::Zh)
        ? L"请选择 Codex Desktop 主程序（仅首次需要）"
        : L"Select Codex Desktop executable (first time only)";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

    if (GetOpenFileNameW(&ofn) && FileExists(filePath)) {
        WriteTextUtf8(appPathFile, filePath);
        return filePath;
    }
    return L"";
}

struct LauncherProxyHints {
    bool chromiumProxyArgs = true;
    std::wstring host = L"127.0.0.1";
    int port = 7890;
    std::wstring type = L"socks5";
    bool hasAuth = false;
};

LauncherProxyHints LoadProxyHintsFromConfig(const std::wstring& configPath) {
    LauncherProxyHints hints;
    if (configPath.empty()) return hints;

    try {
        std::ifstream f(configPath);
        if (!f.is_open()) return hints;
        const auto j = nlohmann::json::parse(f);
        if (j.contains("proxy") && j["proxy"].is_object()) {
            const auto& p = j["proxy"];
            hints.host = Utf8ToWide(p.value("host", "127.0.0.1"));
            hints.port = p.value("port", 7890);
            hints.type = Utf8ToWide(p.value("type", "socks5"));
            const std::string user = p.value("username", p.value("user", ""));
            const std::string pass = p.value("password", p.value("pass", ""));
            hints.hasAuth = !user.empty() || !pass.empty();
        }
        if (j.contains("desktop") && j["desktop"].is_object()) {
            hints.chromiumProxyArgs = j["desktop"].value("chromium_proxy_args", true);
        }
    } catch (...) {
        // 详细配置校验与告警统一由 DLL 侧 Config::Load 输出
    }
    return hints;
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmdLine, int) {
    const AppLang lang = DetectAppLang();
    const std::wstring exeDir = GetParentDir(GetSelfExePath());
    std::wstring rootDir = exeDir.empty() ? L"." : exeDir;
    const std::wstring parentDir = GetParentDir(rootDir);
    if (!FileExists(JoinPath(rootDir, L"app_path.txt")) &&
        (DirExists(JoinPath(parentDir, L"desktop")) || DirExists(JoinPath(parentDir, L"cli")))) {
        rootDir = parentDir;
    }

    const std::wstring targetExe = DetectCodexDesktopExe(rootDir, lang);
    if (targetExe.empty()) {
        MessageBoxW(
            nullptr,
            (lang == AppLang::Zh)
                ? L"未能定位到 Codex Desktop（OpenAI.Codex / chatgpt-desktop.exe / ChatGPT.exe），启动已取消。\n\n可在同目录创建 app_path.txt 指定主程序路径。"
                : L"Failed to locate Codex Desktop (OpenAI.Codex / chatgpt-desktop.exe / ChatGPT.exe). Launch aborted.",
            MsgTitle(lang),
            MB_ICONERROR | MB_OK);
        return 1;
    }

    const std::wstring dllPath = FindProxyDllInDirs({
        exeDir, JoinPath(exeDir, L"desktop"), JoinPath(rootDir, L"desktop"),
        JoinPath(exeDir, L"cli"), JoinPath(rootDir, L"cli"), rootDir
    });
    if (dllPath.empty()) {
        MessageBoxW(
            nullptr,
            (lang == AppLang::Zh)
                ? L"未找到 codex_proxy.dll / version.dll，请确认压缩包文件完整。"
                : L"codex_proxy.dll / version.dll not found.",
            MsgTitle(lang),
            MB_ICONERROR | MB_OK);
        return 1;
    }

    const std::wstring dllDir = GetParentDir(dllPath);
    const std::wstring configPath = FindConfigInDirs({ dllDir, exeDir, rootDir });
    if (!configPath.empty()) {
        SetEnvironmentVariableW(L"CODEX_PROXY_CONFIG", configPath.c_str());
    }

    const LauncherProxyHints hints = LoadProxyHintsFromConfig(configPath);
    const std::wstring userArgs = (lpCmdLine != nullptr) ? TrimPathLine(lpCmdLine) : L"";
    const std::wstring proxyArgs = CodexDesktopLauncher::BuildChromiumProxyArgs(
        hints.chromiumProxyArgs, hints.type, hints.host, hints.port, hints.hasAuth, userArgs);
    const std::wstring fullCmd = CodexDesktopLauncher::BuildDesktopCommandLine(targetExe, proxyArgs, userArgs);

    std::vector<wchar_t> cmdBuf(fullCmd.begin(), fullCmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};

    const std::wstring workDir = CodexDesktopLauncher::IsWindowsAppsReadOnlyPath(targetExe)
        ? exeDir
        : GetParentDir(targetExe);

    if (!CreateProcessW(
            targetExe.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED,
            nullptr, workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
        const DWORD err = GetLastError();
        codex_proxy::RuntimeLog::Error("[桌面启动器] CreateProcessW 失败: target=" + WideToUtf8(targetExe) +
                            ", err=" + std::to_string(err));
        const std::wstring msg = (lang == AppLang::Zh)
            ? (L"无法启动 Codex Desktop：\n" + targetExe + L"\n\n错误码: " + std::to_wstring(err))
            : (L"Failed to launch Codex Desktop:\n" + targetExe + L"\n\nError: " + std::to_wstring(err));
        MessageBoxW(nullptr, msg.c_str(), MsgTitle(lang), MB_ICONERROR | MB_OK);
        return 1;
    }

    std::string injectFailure;
    if (!codex_proxy::RemoteDllLoader::Inject(pi.hProcess, dllPath, &injectFailure)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        codex_proxy::RuntimeLog::Error("[桌面启动器] 注入 codex_proxy.dll 失败: target=" + WideToUtf8(targetExe) +
                            ", reason=" + injectFailure);
        const std::wstring msg = (lang == AppLang::Zh)
            ? (L"注入代理 DLL 失败，已取消启动以防流量直连：\n" + Utf8ToWide(injectFailure))
            : (L"Failed to inject proxy DLL (launch aborted to prevent direct leak):\n" + Utf8ToWide(injectFailure));
        MessageBoxW(nullptr, msg.c_str(), MsgTitle(lang), MB_ICONERROR | MB_OK);
        return 1;
    }

    codex_proxy::RuntimeLog::Info("[桌面启动器] 已注入并启动 Codex Desktop: target=" + WideToUtf8(targetExe) +
                       ", pid=" + std::to_string(pi.dwProcessId) +
                       ", dll=" + WideToUtf8(dllPath) +
                       (proxyArgs.empty() ? "" : (", chromium_args=" + WideToUtf8(proxyArgs))));

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
