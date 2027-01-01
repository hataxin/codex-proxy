// codex-proxy.exe —— 零侵入 Codex CLI / ACP / MCP 透明代理启动包装器
// 约束：绝不向 stdout 写任何内容（保护 JSON-RPC / ACP / MCP / 管道输出），提示只写 stderr 与日志。

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <string>
#include <vector>

#include "../core/RuntimeLog.hpp"
#include "../inject/RemoteDllLoader.hpp"
#include "CodexProxyCliLogic.hpp"
#include "WinLauncherUtil.hpp"

namespace {

using namespace WinLauncher;

void WriteStderrLine(const std::wstring& text) {
    const HANDLE handle = GetStdHandle(STD_ERROR_HANDLE);
    if (handle == NULL || handle == INVALID_HANDLE_VALUE) return;
    const std::wstring line = L"[codex-proxy] " + text + L"\r\n";
    DWORD written = 0;
    DWORD mode = 0;
    if (GetConsoleMode(handle, &mode)) {
        WriteConsoleW(handle, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
        return;
    }
    const std::string utf8 = WideToUtf8(line);
    WriteFile(handle, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
}

void ReportError(const std::wstring& text) {
    WriteStderrLine(text);
    codex_proxy::RuntimeLog::Error("[CLI 包装器] " + WideToUtf8(text));
}

bool PathsEqualInsensitive(const std::wstring& a, const std::wstring& b) {
    return CodexCliLauncher::ToLowerCopy(a) == CodexCliLauncher::ToLowerCopy(b);
}

std::wstring DetectCodexCliExe(const std::wstring& selfDir, const std::wstring& selfExe) {
    // 1. 环境变量显式指定
    const std::wstring envTarget = TrimPathLine(GetEnvVar(L"CODEX_PROXY_TARGET"));
    if (FileExists(envTarget) && !PathsEqualInsensitive(envTarget, selfExe)) {
        return envTarget;
    }

    // 2. 同目录 codex_cli_path.txt 指定
    const std::wstring pathFile = JoinPath(selfDir, L"codex_cli_path.txt");
    if (FileExists(pathFile)) {
        const std::wstring saved = ReadFirstLineUtf8(pathFile);
        if (FileExists(saved) && !PathsEqualInsensitive(saved, selfExe)) {
            return saved;
        }
    }

    // 3. 常见用户安装目录
    const std::wstring userProfile = GetEnvVar(L"USERPROFILE");
    const std::wstring localAppData = GetEnvVar(L"LOCALAPPDATA");
    const std::wstring appData = GetEnvVar(L"APPDATA");
    const std::vector<std::wstring> commonCandidates = {
        userProfile.empty() ? L"" : JoinPath(userProfile, L".local\\bin\\codex.exe"),
        userProfile.empty() ? L"" : JoinPath(userProfile, L".codex\\bin\\codex.exe"),
        userProfile.empty() ? L"" : JoinPath(userProfile, L".cargo\\bin\\codex.exe"),
        localAppData.empty() ? L"" : JoinPath(localAppData, L"Programs\\Codex\\codex.exe"),
        appData.empty() ? L"" : JoinPath(appData, L"npm\\node_modules\\@openai\\codex\\vendor\\x86_64-pc-windows-msvc\\codex\\codex.exe"),
    };
    for (const auto& candidate : commonCandidates) {
        if (FileExists(candidate) && !PathsEqualInsensitive(candidate, selfExe)) {
            return candidate;
        }
    }

    // 4. 系统 PATH 搜索 codex.exe
    std::vector<wchar_t> foundPath(4096, L'\0');
    const DWORD foundLen = SearchPathW(nullptr, L"codex.exe", nullptr, static_cast<DWORD>(foundPath.size()), foundPath.data(), nullptr);
    if (foundLen > 0 && foundLen < foundPath.size()) {
        const std::wstring candidate(foundPath.data(), foundLen);
        if (FileExists(candidate) && !PathsEqualInsensitive(candidate, selfExe)) {
            return candidate;
        }
    }

    return L"";
}

HANDLE PrepareInheritableStdHandle(DWORD stdHandleId) {
    const HANDLE handle = GetStdHandle(stdHandleId);
    if (handle == INVALID_HANDLE_VALUE) return NULL;
    if (handle != NULL) {
        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }
    return handle;
}

HANDLE CreateKillOnCloseJob() {
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job == NULL) return NULL;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        CloseHandle(job);
        return NULL;
    }
    return job;
}

void PrintUsage() {
    WriteStderrLine(L"用法:");
    WriteStderrLine(L"  codex-proxy.exe [codex 参数...]                 自动查找 codex.exe 并以代理模式运行");
    WriteStderrLine(L"  codex-proxy.exe --exec <目标程序> [参数...]     以代理模式运行指定目标程序（如 ACP/MCP）");
    WriteStderrLine(L"  codex-proxy.exe --proxy-help                    显示本帮助信息");
    WriteStderrLine(L"说明:");
    WriteStderrLine(L"  1. codex_proxy.dll 与 config.json 需与本程序放在同一目录。");
    WriteStderrLine(L"  2. 可通过环境变量 CODEX_PROXY_TARGET 或同目录 codex_cli_path.txt 指定 codex.exe 路径。");
}

}  // namespace

int wmain() {
    using namespace CodexCliLauncher;

    SetConsoleCtrlHandler(nullptr, TRUE);

    const std::wstring selfExe = GetSelfExePath();
    const std::wstring selfDir = GetParentDir(selfExe);
    const std::wstring afterSelf = SkipFirstCommandLineToken(GetCommandLineW());
    const ParsedInvocation inv = ParseAfterSelf(afterSelf);

    if (inv.showHelp) {
        PrintUsage();
        return 0;
    }

    const std::wstring dllPath = FindProxyDllInDirs({ selfDir });
    if (dllPath.empty()) {
        ReportError(L"未在包装器目录找到代理 DLL（codex_proxy.dll / version.dll）: " + selfDir);
        return kExitDllMissing;
    }

    std::wstring childCommandLine;
    if (inv.explicitTarget) {
        if (inv.explicitCommandLine.empty()) {
            PrintUsage();
            return kExitUsage;
        }
        childCommandLine = inv.explicitCommandLine;
    } else {
        const std::wstring codexExe = DetectCodexCliExe(selfDir, selfExe);
        if (codexExe.empty()) {
            ReportError(L"未自动检测到 codex.exe。请安装 Codex CLI，或使用 --exec <codex.exe 路径> / 设置 CODEX_PROXY_TARGET。");
            return kExitTargetNotFound;
        }
        childCommandLine = BuildAutoCodexCommandLine(codexExe, inv.codexArgs);
    }

    const std::wstring target = ExtractFirstToken(childCommandLine);

    if (GetEnvVar(L"CODEX_PROXY_CONFIG").empty()) {
        const std::wstring localConfig = JoinPath(selfDir, L"config.json");
        if (FileExists(localConfig)) {
            SetEnvironmentVariableW(L"CODEX_PROXY_CONFIG", localConfig.c_str());
        }
    }

    const HANDLE job = CreateKillOnCloseJob();
    if (job == NULL) {
        codex_proxy::RuntimeLog::Warn("[CLI 包装器] 创建 Job 对象失败，包装器退出时可能遗留子进程, err=" + std::to_string(GetLastError()));
    }

    STARTUPINFOW startupInfo = {};
    startupInfo.cb = sizeof(startupInfo);
    startupInfo.dwFlags = STARTF_USESTDHANDLES;
    startupInfo.hStdInput = PrepareInheritableStdHandle(STD_INPUT_HANDLE);
    startupInfo.hStdOutput = PrepareInheritableStdHandle(STD_OUTPUT_HANDLE);
    startupInfo.hStdError = PrepareInheritableStdHandle(STD_ERROR_HANDLE);

    std::vector<wchar_t> commandBuffer(childCommandLine.begin(), childCommandLine.end());
    commandBuffer.push_back(L'\0');

    PROCESS_INFORMATION processInfo = {};
    if (!CreateProcessW(nullptr, commandBuffer.data(), nullptr, nullptr, TRUE, CREATE_SUSPENDED,
                        nullptr, nullptr, &startupInfo, &processInfo)) {
        const DWORD err = GetLastError();
        ReportError(L"启动目标程序失败: " + target + L", GetLastError=" + std::to_wstring(err) +
                    L"（2/3=路径不存在，5=权限不足，193=架构不符）");
        if (job != NULL) CloseHandle(job);
        return kExitCreateFailed;
    }

    if (job != NULL && !AssignProcessToJobObject(job, processInfo.hProcess)) {
        codex_proxy::RuntimeLog::Warn("[CLI 包装器] 目标进程加入 Job 失败（可能已在不允许嵌套的 Job 中）, err=" +
                           std::to_string(GetLastError()));
    }

    std::string injectFailure;
    if (!codex_proxy::RemoteDllLoader::Inject(processInfo.hProcess, dllPath, &injectFailure)) {
        TerminateProcess(processInfo.hProcess, kExitInjectFailed);
        CloseHandle(processInfo.hThread);
        CloseHandle(processInfo.hProcess);
        ReportError(L"注入代理 DLL 失败，已结束目标进程: " + target + L", 原因: " + Utf8ToWide(injectFailure));
        if (job != NULL) CloseHandle(job);
        return kExitInjectFailed;
    }

    codex_proxy::RuntimeLog::Info("[CLI 包装器] 已注入并启动目标: " + WideToUtf8(target) +
                       ", pid=" + std::to_string(processInfo.dwProcessId) + ", dll=" + WideToUtf8(dllPath));

    ResumeThread(processInfo.hThread);
    CloseHandle(processInfo.hThread);

    WaitForSingleObject(processInfo.hProcess, INFINITE);
    DWORD exitCode = 0;
    if (!GetExitCodeProcess(processInfo.hProcess, &exitCode)) exitCode = 1;
    CloseHandle(processInfo.hProcess);

    codex_proxy::RuntimeLog::Info("[CLI 包装器] 目标进程已退出: " + WideToUtf8(target) + ", exit=" + std::to_string(exitCode));
    if (job != NULL) CloseHandle(job);
    return static_cast<int>(exitCode);
}
