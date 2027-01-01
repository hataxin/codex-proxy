#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>

#include "intercept/ProcessClassifier.hpp"

int main() {
    using namespace codex_proxy;

    assert(ResolveChildExecutableNameA(
               "C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1218.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe",
               nullptr) == "ChatGPT.exe");
    assert(ResolveChildExecutableNameA(
               nullptr,
               "\"C:\\Program Files\\WindowsApps\\OpenAI.Codex\\app\\resources\\codex.exe\" app-server") ==
           "codex.exe");
    assert(ResolveChildExecutableNameA(nullptr, "node.exe --inspect") == "node.exe");

    assert(IsCodexDesktopExecutable("ChatGPT.exe"));
    assert(IsCodexDesktopExecutable("CHATGPT.EXE"));
    assert(IsCodexDesktopExecutable("chatgpt-desktop.exe"));
    assert(!IsCodexDesktopExecutable("codex.exe"));
    assert(!IsCodexDesktopExecutable("node.exe"));

    assert(IsCodexCliExecutable("codex.exe"));
    assert(IsCodexCliExecutable("CODEX.EXE"));
    assert(IsCodexCliExecutable("codex"));
    assert(IsCodexCliExecutable("codex-cli.exe"));
    assert(IsCodexCliExecutable("codex-acp.exe"));
    assert(IsCodexCliExecutable("codex-x86_64-pc-windows-msvc.exe"));
    assert(IsCodexCliExecutable("codex-windows-x64.exe"));
    assert(!IsCodexCliExecutable("uv.exe"));
    assert(!IsCodexCliExecutable("claude.exe"));
    assert(!IsCodexCliExecutable("powershell.exe"));

    assert(IsCodexDesktopNetworkChild("codex.exe"));
    assert(IsCodexDesktopNetworkChild("codex-code-mode-host.exe"));
    assert(IsCodexDesktopNetworkChild("codex-chrome-native-host.exe"));
    assert(IsCodexDesktopNetworkChild("Skydive.exe"));
    assert(!IsCodexDesktopNetworkChild("powershell.exe"));
    assert(!IsCodexDesktopNetworkChild("git.exe"));
    assert(!IsCodexDesktopNetworkChild("rg.exe"));

    return 0;
}
