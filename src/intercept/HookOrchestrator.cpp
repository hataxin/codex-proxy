#include "InterceptState.hpp"

#include <MinHook.h>

namespace codex_proxy::intercept {

namespace {

struct HookDescriptor {
    const wchar_t* moduleName;
    const char* procName;
    LPVOID detourFn;
    LPVOID* origSlot;
};

void RegisterHookTable(const HookDescriptor* entries, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const auto& e = entries[i];
        if (MH_CreateHookApi(e.moduleName, e.procName, e.detourFn, e.origSlot) != MH_OK) {
            RuntimeLog::Error(std::string("Hook 注册失败: ") + e.procName);
        }
    }
}

} // namespace

void InstallAll(bool enableNetworkInterception) {
    if (MH_Initialize() != MH_OK) {
        RuntimeLog::Error("MinHook 初始化失败");
        return;
    }

    auto& o = State().orig;

    const HookDescriptor processHooks[] = {
        {L"kernel32.dll", "CreateProcessW", reinterpret_cast<LPVOID>(DetourCreateProcessW), reinterpret_cast<LPVOID*>(&o.createProcessW)},
        {L"kernel32.dll", "CreateProcessA", reinterpret_cast<LPVOID>(DetourCreateProcessA), reinterpret_cast<LPVOID*>(&o.createProcessA)},
    };
    RegisterHookTable(processHooks, sizeof(processHooks) / sizeof(processHooks[0]));
    InstallDesktopCommandLineHook();

    if (enableNetworkInterception) {
        const HookDescriptor netHooks[] = {
            {L"ws2_32.dll",   "socket",                      reinterpret_cast<LPVOID>(DetourSocket),                    reinterpret_cast<LPVOID*>(&o.socket)},
            {L"ws2_32.dll",   "WSASocketA",                  reinterpret_cast<LPVOID>(DetourWsaSocketA),                reinterpret_cast<LPVOID*>(&o.wsaSocketA)},
            {L"ws2_32.dll",   "WSASocketW",                  reinterpret_cast<LPVOID>(DetourWsaSocketW),                reinterpret_cast<LPVOID*>(&o.wsaSocketW)},
            {L"ws2_32.dll",   "connect",                     reinterpret_cast<LPVOID>(DetourConnect),                   reinterpret_cast<LPVOID*>(&o.connect)},
            {L"ws2_32.dll",   "WSAConnect",                  reinterpret_cast<LPVOID>(DetourWsaConnect),                reinterpret_cast<LPVOID*>(&o.wsaConnect)},
            {L"ws2_32.dll",   "WSAConnectByNameA",           reinterpret_cast<LPVOID>(DetourWsaConnectByNameA),         reinterpret_cast<LPVOID*>(&o.wsaConnectByNameA)},
            {L"ws2_32.dll",   "WSAConnectByNameW",           reinterpret_cast<LPVOID>(DetourWsaConnectByNameW),         reinterpret_cast<LPVOID*>(&o.wsaConnectByNameW)},
            {L"ws2_32.dll",   "closesocket",                 reinterpret_cast<LPVOID>(DetourCloseSocket),               reinterpret_cast<LPVOID*>(&o.closeSocket)},
            {L"ws2_32.dll",   "shutdown",                    reinterpret_cast<LPVOID>(DetourShutdown),                  reinterpret_cast<LPVOID*>(&o.shutdown)},
            {L"ws2_32.dll",   "getaddrinfo",                 reinterpret_cast<LPVOID>(DetourGetAddrInfoA),              reinterpret_cast<LPVOID*>(&o.getAddrInfoA)},
            {L"ws2_32.dll",   "GetAddrInfoW",                reinterpret_cast<LPVOID>(DetourGetAddrInfoW),              reinterpret_cast<LPVOID*>(&o.getAddrInfoW)},
            {L"ws2_32.dll",   "gethostbyname",               reinterpret_cast<LPVOID>(DetourGetHostByName),             reinterpret_cast<LPVOID*>(&o.getHostByName)},
            {L"ws2_32.dll",   "WSAIoctl",                    reinterpret_cast<LPVOID>(DetourWsaIoctl),                  reinterpret_cast<LPVOID*>(&o.wsaIoctl)},
            {L"ws2_32.dll",   "WSAGetOverlappedResult",      reinterpret_cast<LPVOID>(DetourWsaGetOverlappedResult),    reinterpret_cast<LPVOID*>(&o.wsaGetOverlapped)},
            {L"kernel32.dll", "GetQueuedCompletionStatus",   reinterpret_cast<LPVOID>(DetourGetQueuedCompletionStatus), reinterpret_cast<LPVOID*>(&o.getQueuedStatus)},
            {L"kernel32.dll", "GetQueuedCompletionStatusEx", reinterpret_cast<LPVOID>(DetourGetQueuedCompletionStatusEx), reinterpret_cast<LPVOID*>(&o.getQueuedStatusEx)},
            {L"ws2_32.dll",   "send",                        reinterpret_cast<LPVOID>(DetourSend),                      reinterpret_cast<LPVOID*>(&o.send)},
            {L"ws2_32.dll",   "recv",                        reinterpret_cast<LPVOID>(DetourRecv),                      reinterpret_cast<LPVOID*>(&o.recv)},
            {L"ws2_32.dll",   "WSASend",                     reinterpret_cast<LPVOID>(DetourWsaSend),                   reinterpret_cast<LPVOID*>(&o.wsaSend)},
            {L"ws2_32.dll",   "WSARecv",                     reinterpret_cast<LPVOID>(DetourWsaRecv),                   reinterpret_cast<LPVOID*>(&o.wsaRecv)},
            {L"ws2_32.dll",   "sendto",                      reinterpret_cast<LPVOID>(DetourSendTo),                    reinterpret_cast<LPVOID*>(&o.sendTo)},
            {L"ws2_32.dll",   "WSASendTo",                   reinterpret_cast<LPVOID>(DetourWsaSendTo),                 reinterpret_cast<LPVOID*>(&o.wsaSendTo)},
            {L"ws2_32.dll",   "recvfrom",                    reinterpret_cast<LPVOID>(DetourRecvFrom),                  reinterpret_cast<LPVOID*>(&o.recvFrom)},
            {L"ws2_32.dll",   "WSARecvFrom",                 reinterpret_cast<LPVOID>(DetourWsaRecvFrom),               reinterpret_cast<LPVOID*>(&o.wsaRecvFrom)},
        };
        RegisterHookTable(netHooks, sizeof(netHooks) / sizeof(netHooks[0]));
    }

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        RuntimeLog::Error("MinHook 启用全部 Hook 失败");
    } else {
        RuntimeLog::Info(enableNetworkInterception
            ? "拦截引擎已激活（网络 + DNS + UDP + 子进程链）"
            : "拦截引擎已激活（仅进程链模式）");
    }
}

void UninstallAll() {
    {
        std::lock_guard<std::mutex> lock(State().connectExPendingMu);
        State().connectExPending.clear();
    }
    {
        std::unordered_map<SOCKET, UdpRelayState> drained;
        {
            std::lock_guard<std::mutex> lock(State().udpRelayMu);
            drained.swap(State().udpRelays);
        }
        for (const auto& [_, session] : drained) {
            if (session.controlSock != INVALID_SOCKET) CloseSocketRaw(session.controlSock);
        }
    }
    {
        std::lock_guard<std::mutex> lock(State().udpAsyncMu);
        State().udpAsyncSends.clear();
        State().udpAsyncRecvs.clear();
    }
    {
        std::unique_lock<std::shared_mutex> lock(State().localBypassMu);
        State().localBypassSockets.clear();
    }
    {
        std::lock_guard<std::mutex> lock(State().connectExTableMu);
        State().connectExByCatalog.clear();
        State().connectExByTarget.clear();
        State().orig.connectExFallback = nullptr;
    }
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
}

} // namespace codex_proxy::intercept
