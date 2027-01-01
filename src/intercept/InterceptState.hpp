#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mswsock.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "../core/PolicyEngine.hpp"
#include "../core/RuntimeConfig.hpp"
#include "../core/RuntimeLog.hpp"
#include "../transport/NetPrimitives.hpp"
#include "../transport/Socks5UdpRelay.hpp"
#include "../transport/UpstreamTunnel.hpp"
#include "../transport/VirtualIpPool.hpp"

namespace codex_proxy::intercept {

// Detour functions exported to HookOrchestrator
SOCKET WSAAPI DetourSocket(int af, int type, int proto);
SOCKET WSAAPI DetourWsaSocketA(int af, int type, int proto, LPWSAPROTOCOL_INFOA info, GROUP g, DWORD flags);
SOCKET WSAAPI DetourWsaSocketW(int af, int type, int proto, LPWSAPROTOCOL_INFOW info, GROUP g, DWORD flags);
int WSAAPI DetourConnect(SOCKET s, const sockaddr* sa, int saLen);
int WSAAPI DetourWsaConnect(SOCKET s, const sockaddr* sa, int saLen, LPWSABUF caller, LPWSABUF callee, LPQOS sqos, LPQOS gqos);
int WSAAPI DetourShutdown(SOCKET s, int how);
int WSAAPI DetourCloseSocket(SOCKET s);
BOOL WSAAPI DetourWsaConnectByNameA(SOCKET s, LPCSTR node, LPCSTR service, LPDWORD locLen, LPSOCKADDR loc,
                                    LPDWORD remLen, LPSOCKADDR rem, const timeval* tv, LPWSAOVERLAPPED ovl);
BOOL WSAAPI DetourWsaConnectByNameW(SOCKET s, LPWSTR node, LPWSTR service, LPDWORD locLen, LPSOCKADDR loc,
                                    LPDWORD remLen, LPSOCKADDR rem, const timeval* tv, LPWSAOVERLAPPED ovl);
int WSAAPI DetourWsaIoctl(SOCKET s, DWORD code, LPVOID inBuf, DWORD inLen, LPVOID outBuf, DWORD outLen,
                          LPDWORD returned, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb);
BOOL PASCAL DetourConnectEx(SOCKET s, const sockaddr* sa, int saLen, PVOID sendBuf, DWORD sendLen,
                            LPDWORD bytesSent, LPOVERLAPPED ovl);
BOOL WSAAPI DetourWsaGetOverlappedResult(SOCKET s, LPWSAOVERLAPPED ovl, LPDWORD transfer, BOOL wait, LPDWORD flags);
BOOL WINAPI DetourGetQueuedCompletionStatus(HANDLE port, LPDWORD bytes, PULONG_PTR key, LPOVERLAPPED* ovl, DWORD ms);
BOOL WINAPI DetourGetQueuedCompletionStatusEx(HANDLE port, LPOVERLAPPED_ENTRY entries, ULONG count,
                                              PULONG removed, DWORD ms, BOOL alertable);
int WSAAPI DetourSend(SOCKET s, const char* buf, int len, int flags);
int WSAAPI DetourRecv(SOCKET s, char* buf, int len, int flags);
int WSAAPI DetourWsaSend(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags,
                         LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb);
int WSAAPI DetourWsaRecv(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags,
                         LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb);

int WSAAPI DetourGetAddrInfoA(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* result);
int WSAAPI DetourGetAddrInfoW(PCWSTR node, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* result);
hostent* WSAAPI DetourGetHostByName(const char* name);

int WSAAPI DetourSendTo(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int toLen);
int WSAAPI DetourWsaSendTo(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags,
                           const sockaddr* to, int toLen, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb);
int WSAAPI DetourRecvFrom(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromLen);
int WSAAPI DetourWsaRecvFrom(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags,
                             sockaddr* from, LPINT fromLen, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb);

BOOL WINAPI DetourCreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES procAttr, LPSECURITY_ATTRIBUTES thAttr,
                                 BOOL inherit, DWORD flags, LPVOID env, LPCWSTR cwd, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi);
BOOL WINAPI DetourCreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES procAttr, LPSECURITY_ATTRIBUTES thAttr,
                                 BOOL inherit, DWORD flags, LPVOID env, LPCSTR cwd, LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi);

// Derive each original API's exact calling convention and signature from its adapter.
struct OriginalApis {
    decltype(&DetourConnect)                connect = nullptr;
    decltype(&DetourSocket)                 socket = nullptr;
    decltype(&DetourWsaSocketA)             wsaSocketA = nullptr;
    decltype(&DetourWsaSocketW)             wsaSocketW = nullptr;
    decltype(&DetourWsaConnect)             wsaConnect = nullptr;
    decltype(&DetourGetHostByName)          getHostByName = nullptr;
    decltype(&DetourGetAddrInfoA)           getAddrInfoA = nullptr;
    decltype(&DetourGetAddrInfoW)           getAddrInfoW = nullptr;
    decltype(&DetourSend)                   send = nullptr;
    decltype(&DetourRecv)                   recv = nullptr;
    decltype(&DetourSendTo)                 sendTo = nullptr;
    decltype(&DetourRecvFrom)               recvFrom = nullptr;
    decltype(&DetourCloseSocket)            closeSocket = nullptr;
    decltype(&DetourShutdown)               shutdown = nullptr;
    decltype(&DetourWsaSend)                wsaSend = nullptr;
    decltype(&DetourWsaRecv)                wsaRecv = nullptr;
    decltype(&DetourWsaSendTo)              wsaSendTo = nullptr;
    decltype(&DetourWsaRecvFrom)            wsaRecvFrom = nullptr;
    decltype(&DetourWsaConnectByNameA)      wsaConnectByNameA = nullptr;
    decltype(&DetourWsaConnectByNameW)      wsaConnectByNameW = nullptr;
    decltype(&DetourWsaIoctl)               wsaIoctl = nullptr;
    decltype(&DetourWsaGetOverlappedResult) wsaGetOverlapped = nullptr;
    decltype(&DetourGetQueuedCompletionStatus) getQueuedStatus = nullptr;
    decltype(&DetourGetQueuedCompletionStatusEx) getQueuedStatusEx = nullptr;
    LPFN_CONNECTEX                          connectExFallback = nullptr;
    decltype(&DetourCreateProcessW)         createProcessW = nullptr;
    decltype(&DetourCreateProcessA)         createProcessA = nullptr;
    decltype(&::GetCommandLineW)            getCommandLineW = nullptr;
    decltype(&::GetCommandLineA)            getCommandLineA = nullptr;
};

struct PendingConnectEx {
    SOCKET sock = INVALID_SOCKET;
    std::string host;
    uint16_t port = 0;
    const char* initialBuf = nullptr;
    DWORD initialLen = 0;
    LPDWORD bytesSentPtr = nullptr;
    bool isUdp = false;
    ULONGLONG createdTick = 0;
};

struct UdpRelayState {
    SOCKET controlSock = INVALID_SOCKET;
    sockaddr_storage relayAddr{};
    int relayAddrLen = 0;
    bool relayConnected = false;
    std::string defaultHost;
    uint16_t defaultPort = 0;

    void SetTarget(const std::string& host, uint16_t port) {
        if (host.empty() || !port) return;
        defaultHost = host;
        defaultPort = port;
    }
};

struct UdpAsyncSend {
    SOCKET sock = INVALID_SOCKET;
    std::vector<WSABUF> scatterBufs;
    std::vector<uint8_t> headerBytes;
    DWORD payloadBytes = 0;
    LPDWORD userSentPtr = nullptr;
    LPWSAOVERLAPPED_COMPLETION_ROUTINE userRoutine = nullptr;
};

struct UdpAsyncRecv {
    SOCKET sock = INVALID_SOCKET;
    std::vector<uint8_t> wireBuffer;
    std::vector<WSABUF> userBufs;
    LPDWORD userRecvdPtr = nullptr;
    sockaddr* userFrom = nullptr;
    LPINT userFromLen = nullptr;
    sockaddr_storage relayFrom{};
    int relayFromLen = static_cast<int>(sizeof(sockaddr_storage));
    LPWSAOVERLAPPED_COMPLETION_ROUTINE userRoutine = nullptr;
};

struct SharedState {
    OriginalApis orig;

    std::shared_mutex localBypassMu;
    std::unordered_set<SOCKET> localBypassSockets;

    std::mutex connectExPendingMu;
    std::unordered_map<LPOVERLAPPED, PendingConnectEx> connectExPending;

    std::mutex connectExTableMu;
    std::unordered_map<DWORD, LPFN_CONNECTEX> connectExByCatalog;
    std::unordered_map<void*, LPFN_CONNECTEX> connectExByTarget;

    std::mutex udpRelayMu;
    std::unordered_map<SOCKET, UdpRelayState> udpRelays;

    std::mutex udpAsyncMu;
    std::unordered_map<LPWSAOVERLAPPED, std::shared_ptr<UdpAsyncSend>> udpAsyncSends;
    std::unordered_map<LPWSAOVERLAPPED, std::shared_ptr<UdpAsyncRecv>> udpAsyncRecvs;

    net::UdpBackoffGate udpBackoff{60000};
};

SharedState& State();

// String / encoding / process helpers
std::string WideToUtf8(PCWSTR wide);
std::wstring Utf8ToWide(std::string_view utf8);
std::string WideToAnsi(std::wstring_view wide);
std::string CurrentProcessLeafName();

// Socket tracking & loopback bypass helpers
void MarkLocalBypass(SOCKET s, bool enabled);
bool IsLocalBypass(SOCKET s);
bool IsAsyncPendingWsaError(int err);
void UpdateLocalBypassPostConnect(SOCKET s, bool ok, int err);
void CloseSocketRaw(SOCKET s);

// Socket inspection & formatting
bool QuerySocketType(SOCKET s, int* outType);
int QuerySocketTypeOrStream(SOCKET s);
bool QueryCatalogEntryId(SOCKET s, DWORD* outId);
LPFN_CONNECTEX ResolveOrigConnectEx(SOCKET s);
void ApplySocketTimeouts(SOCKET s, int recvMs, int sendMs);
void ConfigureNewSocketForProxy(SOCKET s, int family, const char* apiName);
bool EnsureV4MappedDualStack(SOCKET s, const sockaddr_in6& dst);
std::string FormatSockaddr(const sockaddr* sa);
bool ExtractPortFromSockaddr(const sockaddr* sa, uint16_t* portOut);
bool IsIpLiteral(std::string_view host);
bool IsProxySelfEndpoint(const std::string& host, uint16_t port, const UpstreamEndpoint& ep);

// Upstream resolution & handshakes
bool ShouldUseVirtualIp(const RuntimeConfig& cfg);
bool ResolveOriginalDestination(const sockaddr* sa, std::string* hostOut, uint16_t* portOut);
bool AdaptEndpoint(const sockaddr* addr, int len, int family, sockaddr_storage& out, int& outLen);
bool FirstUpstreamEndpoint(const UpstreamEndpoint& ep, int family, sockaddr_storage& out, int& outLen);
int CallOrigConnect(SOCKET s, const sockaddr* sa, int len, bool viaWsa);
SOCKET ConnectControlTcpToUpstream(const UpstreamEndpoint& ep);
bool ResolveHostByName(const std::string& node, const std::string& service, int family,
                       sockaddr_storage* out, int* outLen, int* outErr);
bool ResolveHostAdaptive(const std::string& node, const std::string& service, const std::string& ipv6Mode,
                         sockaddr_storage* out, int* outLen);
const sockaddr* ResolveDirectBypassAddr(const sockaddr* orig, int origLen, const std::string& host, uint16_t port,
                                        const char* reason, sockaddr_storage* storage, int* outLen);
bool ExecuteUpstreamTcpHandshake(SOCKET s, const std::string& host, uint16_t port);
std::string BuildUpstreamErrorHint(int wsaErr);

// Rate-limited log gates & runtime summary
bool AllowRouteInfoLog();
bool AllowUdpBlockLog();
bool AllowUdpFailLog();
UdpDisposition EffectiveUdpDisposition(const RuntimeConfig& cfg);
std::string FormatUdpPolicyInfo(const RuntimeConfig& cfg);
bool IsUdpBlockBypassed(const RuntimeConfig& cfg, const sockaddr* dst, bool hasPort, uint16_t dstPort);
void LogRuntimeSummaryOnce();

// ConnectEx context registry
void StoreConnectExPending(LPOVERLAPPED ovl, const PendingConnectEx& ctx);
bool TakeConnectExPending(LPOVERLAPPED ovl, PendingConnectEx* out);
void DiscardConnectExPending(LPOVERLAPPED ovl);
bool FinalizeConnectExSocket(SOCKET s);
bool CompleteConnectExOverlapped(LPOVERLAPPED ovl, DWORD* bytesSentOut);

// Cross-module hooks entry points
void StartExitIpProbeOnce();
void InstallDesktopCommandLineHook();
bool ShouldProxyUdpDestination(const sockaddr* sa, const std::string& host, uint16_t port);
bool EnsureUdpRelaySession(SOCKET udpSock, int family, const std::string& defaultHost, uint16_t defaultPort, bool connectNow);
bool QueryUdpDefaultTarget(SOCKET s, std::string* hostOut, uint16_t* portOut);
void SetUdpDefaultTarget(SOCKET s, const std::string& host, uint16_t port);
bool QueryUdpRelayEndpoint(SOCKET s, sockaddr_storage* out, int* outLen);
void MarkUdpRelayConnectedFlag(SOCKET s);
void CleanupUdpSocketState(SOCKET s);
void DiscardUdpAsyncOverlapped(LPWSAOVERLAPPED ovl);
bool CompleteUdpOverlapped(LPWSAOVERLAPPED ovl, DWORD wireBytes, DWORD* userBytesOut);
bool SendUdpBufferWithRetry(SOCKET s, const uint8_t* data, int len, int flags, int timeoutMs);
int RouteUdpConnect(SOCKET s, const sockaddr* sa, int saLen, bool viaWsa);
BOOL RouteUdpConnectEx(SOCKET s, const sockaddr* sa, int saLen, PVOID sendBuf, DWORD sendLen,
                       LPDWORD bytesSent, LPOVERLAPPED ovl, LPFN_CONNECTEX origFn);

void InstallAll(bool enableNetworkInterception);
void UninstallAll();

} // namespace codex_proxy::intercept
