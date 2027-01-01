#pragma once

// CodexNativeHook.exe 的纯逻辑部分（不调用 Win32 API，便于单元测试）。
// 处理 IPackageDebugSettings::EnableDebugging 注册命令行、环境块构造与激活参数解析（-p / -tid）。

#include <cstdint>
#include "LauncherText.hpp"
#include <string>
#include <vector>

namespace CodexNativeHook {

enum class Mode {
    None,
    Attach,   // Windows 激活 MSIX 包时自动回调：CodexNativeHook.exe --attach -p <PID> -tid <TID>
    Enable,   // 注册 IPackageDebugSettings::EnableDebugging
    Disable,  // 取消注册 IPackageDebugSettings::DisableDebugging
    Sync,     // 检测商店自动更新后的新 PackageFullName 并自动重注册
    Status,   // 输出当前状态
};

struct ParsedArgs {
    Mode mode = Mode::None;
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::wstring packageFullName;
    bool silent = false;
};

using codex_proxy::launcher::ToLowerCopy;

inline bool TryParseUInt32(const std::wstring& token, uint32_t* out) {
    if (!out || token.empty()) return false;
    try {
        size_t consumed = 0;
        const unsigned long val = std::stoul(token, &consumed, 0);
        if (consumed != token.size()) return false;
        *out = static_cast<uint32_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

inline ParsedArgs ParseArgs(const std::vector<std::wstring>& args) {
    ParsedArgs out;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::wstring lower = ToLowerCopy(args[i]);
        if (lower == L"--attach") {
            out.mode = Mode::Attach;
        } else if (lower == L"--enable") {
            out.mode = Mode::Enable;
        } else if (lower == L"--disable") {
            out.mode = Mode::Disable;
        } else if (lower == L"--sync") {
            out.mode = Mode::Sync;
        } else if (lower == L"--status") {
            out.mode = Mode::Status;
        } else if (lower == L"--silent" || lower == L"-q") {
            out.silent = true;
        } else if ((lower == L"-p" || lower == L"/p" || lower == L"--pid") && (i + 1) < args.size()) {
            uint32_t v = 0;
            if (TryParseUInt32(args[++i], &v)) {
                out.pid = v;
                if (out.mode == Mode::None) out.mode = Mode::Attach;
            }
        } else if ((lower == L"-tid" || lower == L"/tid" || lower == L"--tid") && (i + 1) < args.size()) {
            uint32_t v = 0;
            if (TryParseUInt32(args[++i], &v)) {
                out.tid = v;
                if (out.mode == Mode::None) out.mode = Mode::Attach;
            }
        } else if ((lower == L"--package" || lower == L"-package") && (i + 1) < args.size()) {
            out.packageFullName = args[++i];
        }
    }
    return out;
}

inline std::wstring BuildDebuggerCommandLine(const std::wstring& shimExePath) {
    if (shimExePath.empty()) return L"";
    std::wstring quoted = shimExePath;
    if (quoted.front() != L'"') {
        quoted = L"\"" + quoted + L"\"";
    }
    return quoted + L" --attach";
}

// 构造供 IPackageDebugSettings::EnableDebugging 使用的双 NUL 结尾环境块。
inline std::vector<wchar_t> BuildPackageEnvironmentBlock(const std::wstring& configPath) {
    std::vector<wchar_t> block;
    if (configPath.empty()) return block;
    const std::wstring entry = L"CODEX_PROXY_CONFIG=" + configPath;
    block.insert(block.end(), entry.begin(), entry.end());
    block.push_back(L'\0');
    block.push_back(L'\0');
    return block;
}

enum ExitCode : int {
    kOk = 0,
    kUsage = 2,
    kPackageNotFound = 3,
    kDllMissing = 4,
    kAccessDenied = 5,
    kComFailed = 6,
    kInjectFailed = 7,
};

enum class SyncAction {
    SkipNotArmed,       // 未启用过原生挂钩（stateFile 缺失或为空），保持关闭
    SkipMissingPackage, // 本机未检测到 OpenAI.Codex 包
    ReapplyCurrent,     // 始终重新调用 EnableDebugging：同时覆盖重启后 PLM 状态清空与商店版本更新
};

inline SyncAction PlanSyncAction(const std::wstring& savedPkg, const std::wstring& currentPkg) {
    if (savedPkg.empty()) return SyncAction::SkipNotArmed;
    if (currentPkg.empty()) return SyncAction::SkipMissingPackage;
    return SyncAction::ReapplyCurrent;
}

inline bool ShouldRetryEnableExitCode(int code) {
    return code == kComFailed;
}

}  // namespace CodexNativeHook
