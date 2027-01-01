#include "InterceptState.hpp"

#include <MinHook.h>

#include <cstring>

namespace codex_proxy::intercept {

namespace {

enum class Route { Direct, ProxyTcp, ProxyUdp, Failed };

// Owned by the caller so a resolved sockaddr remains valid through the OS call.
struct ConnectPlan {
    sockaddr_storage storage{};
    const sockaddr* target;
    int length;
    std::string host;
    uint16_t port = 0;

    ConnectPlan(const sockaddr* sa, int len) : target(sa), length(len) {}

    Route Direct(const char* reason) {
        target = ResolveDirectBypassAddr(target, length, host, port, reason, &storage, &length);
        return Route::Direct;
    }
};

Route FailRoute(int error) {
    WSASetLastError(error);
    return Route::Failed;
}

bool ValidateSockaddrArg(const sockaddr* sa, int saLen) {
    if (!sa) {
        WSASetLastError(WSAEFAULT);
        return false;
    }
    if (saLen < static_cast<int>(sizeof(sockaddr)) ||
        (sa->sa_family == AF_INET6 && saLen < static_cast<int>(sizeof(sockaddr_in6)))) {
        WSASetLastError(WSAEINVAL);
        return false;
    }
    return true;
}

Route PrepareConnect(SOCKET s, ConnectPlan& plan, const char* label) {
    const auto& cfg = RuntimeConfig::Instance();
    const auto* sa = plan.target;
    if (cfg.proxy.port) {
        const int type = QuerySocketTypeOrStream(s);
        if (type == SOCK_DGRAM) {
            const auto mode = EffectiveUdpDisposition(cfg);
            if (mode == UdpDisposition::Proxy) return Route::ProxyUdp;
            if (mode == UdpDisposition::Block) {
                uint16_t port = 0;
                const bool known = ExtractPortFromSockaddr(sa, &port);
                if (!IsUdpBlockBypassed(cfg, sa, known, port)) {
                    if (AllowUdpBlockLog()) RuntimeLog::Warn(std::string(label) + ": 阻断 UDP(" +
                        FormatUdpPolicyInfo(cfg) + "), dst=" + FormatSockaddr(sa));
                    return FailRoute(WSAEACCES);
                }
            }
        }
        if (type != SOCK_STREAM) return Route::Direct;
    }

    if (sa->sa_family == AF_INET6) {
        const auto& ip = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
        if (!IN6_IS_ADDR_V4MAPPED(&ip)) {
            if (!cfg.proxy.port || cfg.policy.ipv6Mode == "direct") return Route::Direct;
            if (cfg.policy.ipv6Mode != "proxy") {
                RuntimeLog::Warn(std::string(label) + ": 按策略阻断 IPv6 连接, sock=" + std::to_string(s));
                return FailRoute(WSAEAFNOSUPPORT);
            }
        }
    } else if (sa->sa_family != AF_INET) {
        return cfg.proxy.port ? FailRoute(WSAEAFNOSUPPORT) : Route::Direct;
    }

    auto& host = plan.host;
    auto& port = plan.port;
    if (!ResolveOriginalDestination(sa, &host, &port) || net::IsLoopbackHostname(host) ||
        IsProxySelfEndpoint(host, port, cfg.proxy)) return Route::Direct;

    const auto verdict = cfg.policy.EvaluateEndpoint(host, sa, port, "tcp");
    if (verdict.action == "direct") {
        if (AllowRouteInfoLog()) RuntimeLog::Info("[路由] direct rule=" +
            (verdict.matchedRule ? verdict.ruleName : "(default)") + ", target=" + host + ":" + std::to_string(port));
        return plan.Direct("[路由] direct");
    }
    if (!cfg.proxy.port) return Route::Direct;
    if (port == 53 && cfg.policy.dnsMode == "direct") return plan.Direct("DNS 直连");
    if (!cfg.policy.IsPortPermitted(port)) {
        if (AllowRouteInfoLog()) RuntimeLog::Info("[路由] 非白名单端口直连 target=" + host + ":" + std::to_string(port));
        return plan.Direct("端口白名单外直连");
    }

    if (AllowRouteInfoLog()) RuntimeLog::Info(std::string(label) + ": 代理转发 " + host + ":" +
                                             std::to_string(port) + ", sock=" + std::to_string(s));
    if (!FirstUpstreamEndpoint(cfg.proxy, sa->sa_family, plan.storage, plan.length)) return FailRoute(WSAEINVAL);
    if (sa->sa_family == AF_INET6 &&
        !EnsureV4MappedDualStack(s, reinterpret_cast<const sockaddr_in6&>(plan.storage))) return Route::Failed;
    plan.target = reinterpret_cast<const sockaddr*>(&plan.storage);
    return Route::ProxyTcp;
}

int HandleTcpOrUdpConnect(SOCKET s, const sockaddr* sa, int saLen, bool viaWsa) {
    const auto& cfg = RuntimeConfig::Instance();
    LogRuntimeSummaryOnce();
    ApplySocketTimeouts(s, cfg.timeouts.recvMs, cfg.timeouts.sendMs);
    if (!ValidateSockaddrArg(sa, saLen)) return SOCKET_ERROR;

    ConnectPlan plan(sa, saLen);
    const auto route = PrepareConnect(s, plan, viaWsa ? "WSAConnect" : "connect");
    if (route == Route::Failed) return SOCKET_ERROR;
    if (route == Route::ProxyUdp) return RouteUdpConnect(s, sa, saLen, viaWsa);
    const int rc = CallOrigConnect(s, plan.target, plan.length, viaWsa);
    if (route == Route::Direct) return rc;
    if (rc != 0) {
        const int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            if (!net::WaitConnectFinished(s, cfg.timeouts.connectMs)) {
                const int waitErr = WSAGetLastError();
                RuntimeLog::Error("连接上游代理超时或失败, wsa=" + std::to_string(waitErr) +
                                  BuildUpstreamErrorHint(waitErr));
                WSASetLastError(waitErr);
                return SOCKET_ERROR;
            }
        } else {
            RuntimeLog::Error("连接上游代理失败, wsa=" + std::to_string(err) + BuildUpstreamErrorHint(err));
            WSASetLastError(err);
            return rc;
        }
    }
    return ExecuteUpstreamTcpHandshake(s, plan.host, plan.port) ? 0 : SOCKET_ERROR;
}

template <typename OrigFn, typename StrT>
BOOL HandleConnectByName(
    const char* apiTag,
    OrigFn origFn,
    SOCKET s,
    StrT nodeRaw,
    StrT svcRaw,
    const std::string& node,
    const std::string& service,
    LPDWORD locLen,
    LPSOCKADDR loc,
    LPDWORD remLen,
    LPSOCKADDR rem,
    const timeval* tv,
    LPWSAOVERLAPPED ovl) {
    if (!origFn) {
        WSASetLastError(WSAEINVAL);
        return FALSE;
    }
    if (net::IsLoopbackHostname(node)) {
        CleanupUdpSocketState(s);
        const BOOL ok = origFn(s, nodeRaw, svcRaw, locLen, loc, remLen, rem, tv, ovl);
        const int err = ok ? 0 : WSAGetLastError();
        UpdateLocalBypassPostConnect(s, ok == TRUE, err);
        if (!ok) WSASetLastError(err);
        return ok;
    }
    MarkLocalBypass(s, false);

    const auto& cfg = RuntimeConfig::Instance();
    if (cfg.proxy.port != 0 && !node.empty() && !ovl) {
        sockaddr_storage resolved{};
        int resolvedLen = 0;
        if (ResolveHostAdaptive(node, service, cfg.policy.ipv6Mode, &resolved, &resolvedLen)) {
            if (rem && remLen && *remLen >= static_cast<DWORD>(resolvedLen)) {
                std::memcpy(rem, &resolved, static_cast<size_t>(resolvedLen));
                *remLen = static_cast<DWORD>(resolvedLen);
            }
            return HandleTcpOrUdpConnect(s, reinterpret_cast<const sockaddr*>(&resolved), resolvedLen, true) == 0 ? TRUE : FALSE;
        }
        RuntimeLog::Warn(std::string(apiTag) + ": 域名解析失败，回退系统实现 " + node);
    }
    return origFn(s, nodeRaw, svcRaw, locLen, loc, remLen, rem, tv, ovl);
}

} // namespace

SOCKET WSAAPI DetourSocket(int af, int type, int proto) {
    const SOCKET s = State().orig.socket(af, type, proto);
    ConfigureNewSocketForProxy(s, af, "socket");
    return s;
}

SOCKET WSAAPI DetourWsaSocketA(int af, int type, int proto, LPWSAPROTOCOL_INFOA info, GROUP g, DWORD flags) {
    const SOCKET s = State().orig.wsaSocketA(af, type, proto, info, g, flags);
    ConfigureNewSocketForProxy(s, af, "WSASocketA");
    return s;
}

SOCKET WSAAPI DetourWsaSocketW(int af, int type, int proto, LPWSAPROTOCOL_INFOW info, GROUP g, DWORD flags) {
    const SOCKET s = State().orig.wsaSocketW(af, type, proto, info, g, flags);
    ConfigureNewSocketForProxy(s, af, "WSASocketW");
    return s;
}

static int ConnectSocket(SOCKET s, const sockaddr* sa, int saLen, bool viaWsa,
                  LPWSABUF caller = nullptr, LPWSABUF callee = nullptr, LPQOS sqos = nullptr, LPQOS gqos = nullptr) {
    if (!net::IsLoopbackEndpoint(sa, saLen)) {
        MarkLocalBypass(s, false);
        return HandleTcpOrUdpConnect(s, sa, saLen, viaWsa);
    }
    CleanupUdpSocketState(s);
    const int rc = viaWsa ? State().orig.wsaConnect(s, sa, saLen, caller, callee, sqos, gqos)
                          : State().orig.connect(s, sa, saLen);
    const int err = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    UpdateLocalBypassPostConnect(s, rc == 0, err);
    if (rc == SOCKET_ERROR) WSASetLastError(err);
    return rc;
}

int WSAAPI DetourConnect(SOCKET s, const sockaddr* sa, int saLen) {
    return ConnectSocket(s, sa, saLen, false);
}

int WSAAPI DetourWsaConnect(SOCKET s, const sockaddr* sa, int saLen,
                            LPWSABUF caller, LPWSABUF callee, LPQOS sqos, LPQOS gqos) {
    return ConnectSocket(s, sa, saLen, true, caller, callee, sqos, gqos);
}

int WSAAPI DetourShutdown(SOCKET s, int how) {
    if (!State().orig.shutdown) {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }
    return State().orig.shutdown(s, how);
}

int WSAAPI DetourCloseSocket(SOCKET s) {
    if (!State().orig.closeSocket) {
        WSASetLastError(WSAEINVAL);
        return SOCKET_ERROR;
    }
    if (IsLocalBypass(s)) {
        const int rc = State().orig.closeSocket(s);
        const int err = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
        if (rc == 0) MarkLocalBypass(s, false);
        if (rc == SOCKET_ERROR) WSASetLastError(err);
        return rc;
    }

    const int rc = State().orig.closeSocket(s);
    if (rc == 0) {
        CleanupUdpSocketState(s);
        MarkLocalBypass(s, false);
    }
    return rc;
}

BOOL WSAAPI DetourWsaConnectByNameA(
    SOCKET s, LPCSTR node, LPCSTR service, LPDWORD locLen, LPSOCKADDR loc,
    LPDWORD remLen, LPSOCKADDR rem, const timeval* tv, LPWSAOVERLAPPED ovl) {
    return HandleConnectByName(
        "WSAConnectByNameA", State().orig.wsaConnectByNameA,
        s, node, service, node ? std::string(node) : std::string{}, service ? std::string(service) : std::string{},
        locLen, loc, remLen, rem, tv, ovl);
}

BOOL WSAAPI DetourWsaConnectByNameW(
    SOCKET s, LPWSTR node, LPWSTR service, LPDWORD locLen, LPSOCKADDR loc,
    LPDWORD remLen, LPSOCKADDR rem, const timeval* tv, LPWSAOVERLAPPED ovl) {
    return HandleConnectByName(
        "WSAConnectByNameW", State().orig.wsaConnectByNameW,
        s, node, service, WideToUtf8(node), WideToUtf8(service),
        locLen, loc, remLen, rem, tv, ovl);
}

int WSAAPI DetourWsaIoctl(
    SOCKET s, DWORD code, LPVOID inBuf, DWORD inLen, LPVOID outBuf, DWORD outLen,
    LPDWORD returned, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!State().orig.wsaIoctl) return SOCKET_ERROR;
    if (IsLocalBypass(s)) {
        return State().orig.wsaIoctl(s, code, inBuf, inLen, outBuf, outLen, returned, ovl, cb);
    }

    const int rc = State().orig.wsaIoctl(s, code, inBuf, inLen, outBuf, outLen, returned, ovl, cb);
    if (rc == 0 && code == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        inBuf && inLen == sizeof(GUID) && outBuf && outLen >= sizeof(LPFN_CONNECTEX)) {
        const GUID guid = *reinterpret_cast<const GUID*>(inBuf);
        if (IsEqualGUID(guid, WSAID_CONNECTEX)) {
            LPFN_CONNECTEX targetFn = *reinterpret_cast<LPFN_CONNECTEX*>(outBuf);
            if (!targetFn) return rc;

            DWORD catalogId = 0;
            const bool hasCatalog = QueryCatalogEntryId(s, &catalogId);
            void* key = reinterpret_cast<void*>(targetFn);

            std::lock_guard<std::mutex> lock(State().connectExTableMu);
            if (hasCatalog && State().connectExByCatalog.count(catalogId)) return rc;
            if (!hasCatalog && State().orig.connectExFallback) return rc;

            if (const auto it = State().connectExByTarget.find(key); it != State().connectExByTarget.end()) {
                if (hasCatalog) State().connectExByCatalog[catalogId] = it->second;
                if (!State().orig.connectExFallback) State().orig.connectExFallback = it->second;
                return rc;
            }

            LPFN_CONNECTEX trampoline = nullptr;
            const MH_STATUS st = MH_CreateHook(key, reinterpret_cast<LPVOID>(DetourConnectEx),
                                               reinterpret_cast<LPVOID*>(&trampoline));
            if (st == MH_OK && MH_EnableHook(key) == MH_OK) {
                State().connectExByTarget[key] = trampoline;
                if (hasCatalog) State().connectExByCatalog[catalogId] = trampoline;
                if (!State().orig.connectExFallback) State().orig.connectExFallback = trampoline;
                RuntimeLog::Info("ConnectEx 动态 Hook 已就绪, catalog=" +
                                 (hasCatalog ? std::to_string(catalogId) : std::string("default")));
            }
        }
    }
    return rc;
}

static void DiscardIo(LPOVERLAPPED ovl) {
    DiscardConnectExPending(ovl);
    DiscardUdpAsyncOverlapped(ovl);
}

// Winsock reports handshake failure to its caller. IOCP preserves the
// queued status and reports the error in the log for both polling methods.
static bool CompleteIo(LPOVERLAPPED ovl, DWORD* bytes, const char* queueError = nullptr) {
    DWORD initial = 0;
    if (!CompleteConnectExOverlapped(ovl, &initial)) {
        if (!queueError) {
            if (!WSAGetLastError()) WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        RuntimeLog::Error(queueError);
    }
    if (bytes) {
        if (initial) *bytes = initial;
        DWORD user = 0;
        if (CompleteUdpOverlapped(ovl, *bytes, &user)) *bytes = user;
    }
    return true;
}

BOOL PASCAL DetourConnectEx(
    SOCKET s, const sockaddr* sa, int saLen, PVOID sendBuf, DWORD sendLen,
    LPDWORD bytesSent, LPOVERLAPPED ovl) {
    LPFN_CONNECTEX origFn = ResolveOrigConnectEx(s);
    if (!origFn) {
        WSASetLastError(WSAEINVAL);
        return FALSE;
    }
    if (!ValidateSockaddrArg(sa, saLen)) return FALSE;

    if (net::IsLoopbackEndpoint(sa, saLen)) {
        DiscardIo(ovl);
        CleanupUdpSocketState(s);
        const BOOL ok = origFn(s, sa, saLen, sendBuf, sendLen, bytesSent, ovl);
        const int err = ok ? 0 : WSAGetLastError();
        UpdateLocalBypassPostConnect(s, ok == TRUE, err);
        if (!ok) WSASetLastError(err);
        return ok;
    }
    MarkLocalBypass(s, false);

    const auto& cfg = RuntimeConfig::Instance();
    LogRuntimeSummaryOnce();
    ApplySocketTimeouts(s, cfg.timeouts.recvMs, cfg.timeouts.sendMs);

    ConnectPlan plan(sa, saLen);
    const auto route = PrepareConnect(s, plan, "ConnectEx");
    if (route == Route::Failed) return FALSE;
    if (route == Route::ProxyUdp) return RouteUdpConnectEx(s, sa, saLen, sendBuf, sendLen, bytesSent, ovl, origFn);
    if (route == Route::Direct) return origFn(s, plan.target, plan.length, sendBuf, sendLen, bytesSent, ovl);

    DWORD dummySent = 0;
    const BOOL ok = origFn(s, plan.target, plan.length, nullptr, 0, bytesSent ? bytesSent : &dummySent, ovl);
    if (!ok) {
        const int err = WSAGetLastError();
        if (err == WSA_IO_PENDING) {
            if (ovl) StoreConnectExPending(ovl, {s, plan.host, plan.port, static_cast<const char*>(sendBuf), sendLen, bytesSent});
            return FALSE;
        }
        RuntimeLog::Error("ConnectEx 连接代理失败, wsa=" + std::to_string(err) + BuildUpstreamErrorHint(err));
        WSASetLastError(err);
        return FALSE;
    }

    if (!FinalizeConnectExSocket(s) || !ExecuteUpstreamTcpHandshake(s, plan.host, plan.port)) {
        return FALSE;
    }
    if (sendBuf && sendLen > 0) {
        if (!net::SendExact(s, sendBuf, static_cast<int>(sendLen), cfg.timeouts.sendMs)) return FALSE;
        if (bytesSent) *bytesSent = sendLen;
    }
    return TRUE;
}

BOOL WSAAPI DetourWsaGetOverlappedResult(
    SOCKET s, LPWSAOVERLAPPED ovl, LPDWORD transfer, BOOL wait, LPDWORD flags) {
    if (!State().orig.wsaGetOverlapped) {
        WSASetLastError(WSAEINVAL);
        return FALSE;
    }
    if (IsLocalBypass(s)) {
        return State().orig.wsaGetOverlapped(s, ovl, transfer, wait, flags);
    }
    const BOOL ok = State().orig.wsaGetOverlapped(s, ovl, transfer, wait, flags);
    if (ok && ovl && !CompleteIo(ovl, transfer)) return FALSE;
    if (!ok && ovl && WSAGetLastError() != WSA_IO_INCOMPLETE) DiscardIo(ovl);
    return ok;
}

BOOL WINAPI DetourGetQueuedCompletionStatus(
    HANDLE port, LPDWORD bytes, PULONG_PTR key, LPOVERLAPPED* ovl, DWORD ms) {
    if (!State().orig.getQueuedStatus) {
        SetLastError(ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    const BOOL ok = State().orig.getQueuedStatus(port, bytes, key, ovl, ms);
    if (ovl && *ovl) {
        if (ok) CompleteIo(*ovl, bytes, "IOCP(单事件): ConnectEx 代理握手失败");
        else DiscardIo(*ovl);
    }
    return ok;
}

BOOL WINAPI DetourGetQueuedCompletionStatusEx(
    HANDLE port, LPOVERLAPPED_ENTRY entries, ULONG count, PULONG removed, DWORD ms, BOOL alertable) {
    if (!State().orig.getQueuedStatusEx) {
        SetLastError(ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    const BOOL ok = State().orig.getQueuedStatusEx(port, entries, count, removed, ms, alertable);
    if (entries && removed) {
        for (ULONG i = 0; i < *removed; ++i) {
            auto& entry = entries[i];
            if (!entry.lpOverlapped) continue;
            if (!ok || static_cast<LONG>(entry.Internal) != 0) DiscardIo(entry.lpOverlapped);
            else CompleteIo(entry.lpOverlapped, &entry.dwNumberOfBytesTransferred, "IOCP(批量): ConnectEx 代理握手失败");
        }
    }
    return ok;
}

} // namespace codex_proxy::intercept
