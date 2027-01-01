#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cwchar>
#include <memory>
#include <string>

#include "core/RuntimeConfig.hpp"
#include "core/RuntimeLog.hpp"
#include "core/RuntimeState.hpp"
#include "intercept/ProcessClassifier.hpp"

namespace codex_proxy::intercept {
void InstallAll(bool enableNetworkInterception);
void UninstallAll();
} // namespace codex_proxy::intercept

namespace codex_proxy::version_shim {
bool Initialize();
void Shutdown();
} // namespace codex_proxy::version_shim

namespace {

HANDLE g_instanceMutex = nullptr;
bool g_hooksActive = false;

bool ClaimSingleProcessInstance() {
    wchar_t name[64] = {};
    std::swprintf(
        name,
        sizeof(name) / sizeof(name[0]),
        L"Local\\CodexProxy_Hooks_%lu",
        static_cast<unsigned long>(GetCurrentProcessId()));
    HANDLE h = CreateMutexW(nullptr, FALSE, name);
    if (!h) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        return false;
    }
    g_instanceMutex = h;
    return true;
}

void ReleaseSingleProcessInstance() {
    if (g_instanceMutex) {
        CloseHandle(g_instanceMutex);
        g_instanceMutex = nullptr;
    }
}

std::string CurrentExecutableName() {
    char buf[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return "Unknown";
    return codex_proxy::ExtractProcessLeaf(buf);
}

bool ShouldBypassNetworkService() {
    const wchar_t* cmd = GetCommandLineW();
    if (!cmd) return false;
    return std::wcsstr(cmd, L"--utility-sub-type=network.mojom.NetworkService") != nullptr &&
           std::wcsstr(cmd, L"--proxy-server=") != nullptr;
}

std::wstring WideFromCodePage(const std::string& input, UINT cp) {
    if (input.empty()) return {};
    const int n = MultiByteToWideChar(cp, 0, input.data(), static_cast<int>(input.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(cp, 0, input.data(), static_cast<int>(input.size()), out.data(), n);
    return out;
}

void PersistLoadStatus(bool ok) {
    const std::string dir = codex_proxy::RuntimeLog::DirectoryPath();
    if (dir.empty()) return;
    const std::wstring target =
        WideFromCodePage(dir, CP_ACP) + L"\\" + WideFromCodePage(codex_proxy::RuntimeState::kStatusFileName, CP_ACP);
    const std::string fp = codex_proxy::RuntimeState::CurrentModuleFingerprint();
    if (ok) {
        bool readOk = false;
        const std::string prev = codex_proxy::fs_io::ReadTextFile(target, 16u * 1024u, &readOk);
        if (readOk && codex_proxy::RuntimeState::MatchesPreviousSuccess(prev, fp)) return;
    }

    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    const int64_t epochMs = static_cast<int64_t>((ui.QuadPart - 116444736000000000ULL) / 10000ULL);
    const std::string body = codex_proxy::RuntimeState::FormatLoadStatusJson(
        fp, ok, static_cast<unsigned long>(GetCurrentProcessId()), CurrentExecutableName(), epochMs);
    if (!codex_proxy::fs_io::WriteTextAtomic(target, body)) {
        codex_proxy::RuntimeLog::Warn("状态文件写入失败（日志目录可能不可写）");
    }
}

struct AlertContext {
    bool ok = false;
    std::wstring text;
};

DWORD WINAPI AlertWorkerProc(LPVOID arg) {
    std::unique_ptr<AlertContext> ctx(static_cast<AlertContext*>(arg));
    if (!ctx) return 0;
    Sleep(800);

    HMODULE user32 = LoadLibraryW(L"user32.dll");
    if (!user32) return 0;
    using MsgBoxFn = int (WINAPI*)(HWND, LPCWSTR, LPCWSTR, UINT);
    auto msgBox = reinterpret_cast<MsgBoxFn>(GetProcAddress(user32, "MessageBoxW"));
    if (msgBox) {
        const UINT flags = MB_TOPMOST | MB_SETFOREGROUND | MB_YESNO |
                           (ctx->ok ? MB_ICONINFORMATION : MB_ICONERROR);
        if (msgBox(nullptr, ctx->text.c_str(), L"Codex-Proxy 状态", flags) == IDYES) {
            if (HMODULE shell32 = LoadLibraryW(L"shell32.dll")) {
                using ShellExecFn = HINSTANCE (WINAPI*)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
                if (auto shellExec = reinterpret_cast<ShellExecFn>(GetProcAddress(shell32, "ShellExecuteW"))) {
                    const std::wstring dir = WideFromCodePage(codex_proxy::RuntimeLog::DirectoryPath(), CP_UTF8);
                    if (!dir.empty()) shellExec(nullptr, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                FreeLibrary(shell32);
            }
        }
    }
    FreeLibrary(user32);
    return 0;
}

void PublishLoadNotification(bool ok) {
    const auto& cfg = codex_proxy::RuntimeConfig::Instance();
    if (cfg.uiLoadNotify == "none") return;
    if (cfg.uiLoadNotify != "messagebox") {
        PersistLoadStatus(ok);
        return;
    }

    auto* ctx = new AlertContext{};
    ctx->ok = ok;
    ctx->text = ok
        ? L"Codex-Proxy 已激活并完成 Hook 挂载。\n\n是否打开日志目录查看代理状态？"
        : L"Codex-Proxy 配置加载失败，当前处于旁路模式。\n\n是否打开日志目录排查原因？";

    HANDLE th = CreateThread(nullptr, 0, AlertWorkerProc, ctx, 0, nullptr);
    if (th) {
        CloseHandle(th);
    } else {
        delete ctx;
    }
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE moduleHandle, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(moduleHandle);
        codex_proxy::version_shim::Initialize();

        const std::string procName = CurrentExecutableName();
        codex_proxy::RuntimeLog::Info("Codex-Proxy 核心已载入，宿主=" + procName);

        if (!codex_proxy::RuntimeConfig::Instance().Load("config.json")) {
            codex_proxy::RuntimeLog::Error("配置加载失败，已进入旁路模式（不安装 Hook）");
            PublishLoadNotification(false);
            return TRUE;
        }

        if (!ClaimSingleProcessInstance()) {
            codex_proxy::RuntimeLog::Warn("同进程已有活跃代理实例，跳过重复 Hook 安装");
            return TRUE;
        }
        g_hooksActive = true;

        const bool skipNetHooks = codex_proxy::IsCodexDesktopExecutable(procName) && ShouldBypassNetworkService();
        codex_proxy::RuntimeLog::Info(
            skipNetHooks
                ? "宿主 " + procName + " 启用 NetworkService 旁路模式（保留子进程链 Hook）"
                : "宿主 " + procName + " 启用全量代理模式（Winsock + DNS + UDP + 子进程链）");
        codex_proxy::intercept::InstallAll(!skipNetHooks);
        PublishLoadNotification(true);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (reserved != nullptr) {
            codex_proxy::RuntimeLog::EmitDetachInfo("宿主进程正在退出，跳过卸载清理");
            return TRUE;
        }
        if (g_hooksActive) {
            codex_proxy::intercept::UninstallAll();
            ReleaseSingleProcessInstance();
            g_hooksActive = false;
        }
        codex_proxy::version_shim::Shutdown();
        codex_proxy::RuntimeLog::Info("Codex-Proxy 核心已卸载");
    }
    return TRUE;
}
