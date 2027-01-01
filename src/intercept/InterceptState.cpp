#include "InterceptState.hpp"
#include "ProcessClassifier.hpp"

#include <algorithm>
#include <cstring>

namespace codex_proxy::intercept {

namespace {
constexpr ULONGLONG kPendingConnectExTtlMs = 60000;
std::once_flag g_summaryOnce;
} // namespace

SharedState& State() {
    static SharedState s_state;
    return s_state;
}

std::string WideToUtf8(PCWSTR wide) {
    if (!wide || !*wide) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::string WideToAnsi(std::wstring_view wide) {
    if (wide.empty()) return {};
    const int needed = WideCharToMultiByte(CP_ACP, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_ACP, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string CurrentProcessLeafName() {
    static std::string s_leaf;
    static std::once_flag s_once;
    std::call_once(s_once, []() {
        char buf[MAX_PATH] = {};
        const DWORD len = GetModuleFileNameA(nullptr, buf, MAX_PATH);
        if (len > 0 && len < MAX_PATH) {
            s_leaf = ExtractProcessLeaf(std::string_view(buf, len));
        }
    });
    return s_leaf;
}

void MarkLocalBypass(SOCKET s, bool enabled) {
    if (s == INVALID_SOCKET) return;
    std::unique_lock<std::shared_mutex> lock(State().localBypassMu);
    if (enabled) State().localBypassSockets.insert(s);
    else State().localBypassSockets.erase(s);
}

bool IsLocalBypass(SOCKET s) {
    if (s == INVALID_SOCKET) return false;
    std::shared_lock<std::shared_mutex> lock(State().localBypassMu);
    return State().localBypassSockets.find(s) != State().localBypassSockets.end();
}

bool IsAsyncPendingWsaError(int err) {
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS || err == WSAEALREADY || err == WSA_IO_PENDING;
}

void UpdateLocalBypassPostConnect(SOCKET s, bool ok, int err) {
    MarkLocalBypass(s, ok || IsAsyncPendingWsaError(err));
}

int CallOrigConnect(SOCKET s, const sockaddr* sa, int len, bool viaWsa) {
    return viaWsa ? State().orig.wsaConnect(s, sa, len, nullptr, nullptr, nullptr, nullptr)
                  : State().orig.connect(s, sa, len);
}

void CloseSocketRaw(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    if (State().orig.closeSocket) State().orig.closeSocket(s);
    else closesocket(s);
}

bool QuerySocketType(SOCKET s, int* outType) {
    if (!outType) return false;
    int val = 0;
    int len = sizeof(val);
    if (getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&val), &len) != 0) {
        *outType = 0;
        return false;
    }
    *outType = val;
    return true;
}

int QuerySocketTypeOrStream(SOCKET s) {
    int type = 0;
    return QuerySocketType(s, &type) ? type : SOCK_STREAM;
}

bool QueryCatalogEntryId(SOCKET s, DWORD* outId) {
    if (!outId) return false;
    WSAPROTOCOL_INFOW info{};
    int len = sizeof(info);
    if (getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char*>(&info), &len) != 0) {
        *outId = 0;
        return false;
    }
    *outId = info.dwCatalogEntryId;
    return true;
}

LPFN_CONNECTEX ResolveOrigConnectEx(SOCKET s) {
    DWORD catalogId = 0;
    if (QueryCatalogEntryId(s, &catalogId)) {
        std::lock_guard<std::mutex> lock(State().connectExTableMu);
        const auto it = State().connectExByCatalog.find(catalogId);
        if (it != State().connectExByCatalog.end() && it->second) {
            return it->second;
        }
    }
    return State().orig.connectExFallback;
}

void ApplySocketTimeouts(SOCKET s, int recvMs, int sendMs) {
    if (s == INVALID_SOCKET) return;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&recvMs), sizeof(recvMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendMs), sizeof(sendMs));
}

void ConfigureNewSocketForProxy(SOCKET s, int family, const char* apiName) {
    if (s == INVALID_SOCKET || family != AF_INET6) return;
    const auto& cfg = RuntimeConfig::Instance();
    if (cfg.proxy.port == 0 || cfg.policy.ipv6Mode != "proxy") return;
    int err = 0;
    if (net::EnableDualStackIfV6(s, family, &err) == net::DualStackStatus::Failed) {
        RuntimeLog::Warn(std::string(apiName) + ": IPv6 dual-stack 配置失败, wsa=" + std::to_string(err));
    }
}

bool EnsureV4MappedDualStack(SOCKET s, const sockaddr_in6& dst) {
    if (!net::IsV4MappedV6(dst)) return true;
    int err = 0;
    if (net::EnableDualStackIfV6(s, AF_INET6, &err) != net::DualStackStatus::Failed) return true;
    const int finalErr = err != 0 ? err : WSAEAFNOSUPPORT;
    RuntimeLog::Error("IPv6 socket 无法切换到 dual-stack 以访问 v4-mapped 代理端点, wsa=" + std::to_string(finalErr));
    WSASetLastError(finalErr);
    return false;
}

std::string FormatSockaddr(const sockaddr* sa) {
    if (!sa) return {};
    if (sa->sa_family == AF_INET) {
        const auto* a4 = reinterpret_cast<const sockaddr_in*>(sa);
        char buf[INET_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET, &a4->sin_addr, buf, sizeof(buf))) return {};
        return std::string(buf) + ":" + std::to_string(ntohs(a4->sin_port));
    }
    if (sa->sa_family == AF_INET6) {
        const auto* a6 = reinterpret_cast<const sockaddr_in6*>(sa);
        char buf[INET6_ADDRSTRLEN] = {};
        if (!inet_ntop(AF_INET6, &a6->sin6_addr, buf, sizeof(buf))) return {};
        return std::string(buf) + ":" + std::to_string(ntohs(a6->sin6_port));
    }
    return {};
}

bool ExtractPortFromSockaddr(const sockaddr* sa, uint16_t* portOut) {
    if (!portOut) return false;
    *portOut = 0;
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        *portOut = ntohs(reinterpret_cast<const sockaddr_in*>(sa)->sin_port);
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        *portOut = ntohs(reinterpret_cast<const sockaddr_in6*>(sa)->sin6_port);
        return true;
    }
    return false;
}

bool IsIpLiteral(std::string_view host) {
    if (host.empty() || host.size() >= INET6_ADDRSTRLEN ||
        (host.find(':') == host.npos && (host.front() < '0' || host.front() > '9'))) return false;
    const std::string s(host);
    in_addr v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) return true;
    in6_addr v6{};
    return inet_pton(AF_INET6, s.c_str(), &v6) == 1;
}

bool IsProxySelfEndpoint(const std::string& host, uint16_t port, const UpstreamEndpoint& ep) {
    return port == ep.port && (host == ep.host || host == "127.0.0.1");
}

bool ShouldUseVirtualIp(const RuntimeConfig& cfg) {
    return cfg.fakeIp.enabled && cfg.proxy.port != 0;
}

bool ResolveOriginalDestination(const sockaddr* sa, std::string* hostOut, uint16_t* portOut) {
    uint16_t port = 0;
    if (!ExtractPortFromSockaddr(sa, &port)) return false;
    if (portOut) *portOut = port;
    if (!hostOut) return true;

    if (const auto v4 = Ipv4NetworkOrder(sa)) {
        auto& pool = VirtualIpPool::Instance();
        *hostOut = pool.Contains(*v4) ? pool.LookupDomain(*v4) : std::string{};
        if (hostOut->empty()) *hostOut = VirtualIpPool::FormatIpv4(*v4);
    } else {
        char buf[INET6_ADDRSTRLEN] = {};
        const auto& ip = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
        *hostOut = inet_ntop(AF_INET6, &ip, buf, sizeof(buf)) ? std::string(buf) : std::string{};
    }
    return true;
}

// Keep native addresses intact, including the IPv6 scope ID. Only IPv4 can be mapped.
bool AdaptEndpoint(const sockaddr* addr, int len, int family, sockaddr_storage& out, int& outLen) {
    out = {};
    outLen = 0;
    if (!addr || len < int(sizeof(addr->sa_family))) return false;
    if (addr->sa_family == AF_INET && len >= int(sizeof(sockaddr_in))) {
        if (family == AF_INET6) {
            const auto& src = *reinterpret_cast<const sockaddr_in*>(addr);
            auto& dst = reinterpret_cast<sockaddr_in6&>(out);
            dst.sin6_family = AF_INET6;
            dst.sin6_port = src.sin_port;
            dst.sin6_addr.u.Byte[10] = dst.sin6_addr.u.Byte[11] = 0xff;
            std::memcpy(&dst.sin6_addr.u.Byte[12], &src.sin_addr, sizeof(src.sin_addr));
            outLen = sizeof(dst);
            return true;
        }
        outLen = sizeof(sockaddr_in);
    } else if (addr->sa_family == AF_INET6 && family != AF_INET && len >= int(sizeof(sockaddr_in6))) {
        outLen = sizeof(sockaddr_in6);
    } else {
        return false;
    }
    std::memcpy(&out, addr, outLen);
    return true;
}

namespace {
struct Endpoint {
    sockaddr_storage addr{};
    int len = 0;
};

// Stop after the first usable address for stream sockets. The UDP control
// connection can try every distinct address returned by the resolver.
template<class Visitor>
void VisitUpstreams(const UpstreamEndpoint& ep, int family, Visitor visit) {
    if (ep.host.empty() || ep.port <= 0 || ep.port > 65535) return;
    const auto append = [&](const sockaddr* sa, int len) {
        Endpoint item;
        if (!AdaptEndpoint(sa, len, family, item.addr, item.len)) return false;
        const auto port = htons(static_cast<uint16_t>(ep.port));
        if (item.addr.ss_family == AF_INET) reinterpret_cast<sockaddr_in&>(item.addr).sin_port = port;
        else reinterpret_cast<sockaddr_in6&>(item.addr).sin6_port = port;
        return visit(item);
    };

    sockaddr_in v4{};
    sockaddr_in6 v6{};
    if (inet_pton(AF_INET, ep.host.c_str(), &v4.sin_addr) == 1) {
        v4.sin_family = AF_INET;
        append(reinterpret_cast<const sockaddr*>(&v4), sizeof(v4));
    } else if (inet_pton(AF_INET6, ep.host.c_str(), &v6.sin6_addr) == 1) {
        v6.sin6_family = AF_INET6;
        append(reinterpret_cast<const sockaddr*>(&v6), sizeof(v6));
    } else {
        addrinfo hints{};
        hints.ai_family = family == AF_INET ? AF_INET : AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* res = nullptr;
        auto resolve = State().orig.getAddrInfoA ? State().orig.getAddrInfoA : getaddrinfo;
        if (resolve(ep.host.c_str(), nullptr, &hints, &res) != 0 || !res) return;
        std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(res, freeaddrinfo);
        for (auto* it = res; it; it = it->ai_next) {
            if (append(it->ai_addr, static_cast<int>(it->ai_addrlen))) break;
        }
    }
}
} // namespace

bool FirstUpstreamEndpoint(const UpstreamEndpoint& ep, int family, sockaddr_storage& out, int& outLen) {
    outLen = 0;
    VisitUpstreams(ep, family, [&](const Endpoint& item) {
        out = item.addr;
        outLen = item.len;
        return true;
    });
    return outLen != 0;
}

SOCKET ConnectControlTcpToUpstream(const UpstreamEndpoint& ep) {
    std::vector<Endpoint> endpoints;
    VisitUpstreams(ep, AF_UNSPEC, [&](const Endpoint& item) {
        const auto same = [&](const Endpoint& prev) {
            return prev.len == item.len && std::memcmp(&prev.addr, &item.addr, item.len) == 0;
        };
        if (std::none_of(endpoints.begin(), endpoints.end(), same)) endpoints.push_back(item);
        return false;
    });

    const int connectMs = RuntimeConfig::Instance().timeouts.connectMs;
    int lastErr = 0;
    for (const auto& endpoint : endpoints) {
        SOCKET sock = socket(endpoint.addr.ss_family, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) {
            lastErr = WSAGetLastError();
            continue;
        }
        u_long nonBlocking = 1;
        ioctlsocket(sock, FIONBIO, &nonBlocking);
        const int rc = State().orig.connect
            ? State().orig.connect(sock, reinterpret_cast<const sockaddr*>(&endpoint.addr), endpoint.len)
            : connect(sock, reinterpret_cast<const sockaddr*>(&endpoint.addr), endpoint.len);
        if (rc != 0) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                if (!net::WaitConnectFinished(sock, connectMs)) {
                    lastErr = WSAGetLastError();
                    CloseSocketRaw(sock);
                    continue;
                }
            } else {
                lastErr = err;
                CloseSocketRaw(sock);
                continue;
            }
        }
        nonBlocking = 0;
        ioctlsocket(sock, FIONBIO, &nonBlocking);
        return sock;
    }
    if (lastErr != 0) WSASetLastError(lastErr);
    return INVALID_SOCKET;
}

bool ResolveHostByName(
    const std::string& node,
    const std::string& service,
    int family,
    sockaddr_storage* out,
    int* outLen,
    int* outErr) {
    if (!out || !outLen) return false;
    addrinfo hints{};
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    const char* svc = service.empty() ? nullptr : service.c_str();
    const int rc = State().orig.getAddrInfoA
        ? State().orig.getAddrInfoA(node.c_str(), svc, &hints, &res)
        : getaddrinfo(node.c_str(), svc, &hints, &res);
    if (outErr) *outErr = rc;
    if (rc != 0 || !res) {
        if (res) freeaddrinfo(res);
        return false;
    }
    if (res->ai_addrlen == 0 || res->ai_addrlen > sizeof(sockaddr_storage)) {
        freeaddrinfo(res);
        if (outErr) *outErr = EAI_FAIL;
        return false;
    }
    std::memset(out, 0, sizeof(*out));
    std::memcpy(out, res->ai_addr, res->ai_addrlen);
    *outLen = static_cast<int>(res->ai_addrlen);
    freeaddrinfo(res);
    return true;
}

bool ResolveHostAdaptive(
    const std::string& node,
    const std::string& service,
    const std::string& ipv6Mode,
    sockaddr_storage* out,
    int* outLen) {
    if (!out || !outLen || node.empty()) return false;
    int err = 0;
    if ((ipv6Mode == "proxy" || ipv6Mode == "direct") &&
        ResolveHostByName(node, service, AF_INET6, out, outLen, &err)) {
        return true;
    }
    return ResolveHostByName(node, service, AF_INET, out, outLen, &err);
}

const sockaddr* ResolveDirectBypassAddr(
    const sockaddr* orig,
    int origLen,
    const std::string& host,
    uint16_t port,
    const char* reason,
    sockaddr_storage* storage,
    int* outLen) {
    *outLen = origLen;
    if (!orig || !storage || host.empty() || port == 0 || !RuntimeConfig::Instance().fakeIp.enabled) {
        return orig;
    }

    const auto addr = Ipv4NetworkOrder(orig);
    if (!addr || !VirtualIpPool::Instance().Contains(*addr) || IsIpLiteral(host)) return orig;

    const std::string svc = std::to_string(port);
    int resolvedLen = 0;
    int err = 0;
    bool ok = ResolveHostByName(host, svc, orig->sa_family, storage, &resolvedLen, &err);
    if (!ok && orig->sa_family == AF_INET6) {
        sockaddr_storage v4{};
        int len = 0;
        ok = ResolveHostByName(host, svc, AF_INET, &v4, &len, &err) && v4.ss_family == AF_INET &&
             AdaptEndpoint(reinterpret_cast<const sockaddr*>(&v4), len, AF_INET6, *storage, resolvedLen);
        if (ok) reinterpret_cast<sockaddr_in6&>(*storage).sin6_port = htons(port);
    }

    if (ok) {
        *outLen = resolvedLen;
        if (AllowRouteInfoLog()) {
            RuntimeLog::Info(std::string(reason) + ": FakeIP 重解析直连 -> " + FormatSockaddr(reinterpret_cast<const sockaddr*>(storage)));
        }
        return reinterpret_cast<const sockaddr*>(storage);
    }
    RuntimeLog::Warn(std::string(reason) + ": FakeIP 重解析失败，回退原始地址 " + host + ":" + std::to_string(port));
    return orig;
}

bool ExecuteUpstreamTcpHandshake(SOCKET s, const std::string& host, uint16_t port) {
    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    if (getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen) != 0) {
        WSASetLastError(WSAENOTCONN);
        return false;
    }

    const auto& cfg = RuntimeConfig::Instance();
    const int budget = cfg.timeouts.BudgetMs();

    bool ok = false;
    if (cfg.proxy.protocol == "socks5") {
        ok = tunnel::OpenSocks5TcpTunnel(s, host, port, budget);
    } else if (cfg.proxy.protocol == "http") {
        ok = tunnel::OpenHttpConnectTunnel(s, host, port, budget);
    }
    if (!ok) {
        WSASetLastError(WSAECONNREFUSED);
        return false;
    }
    return true;
}

std::string BuildUpstreamErrorHint(int wsaErr) {
    if (wsaErr != WSAECONNREFUSED && wsaErr != WSAETIMEDOUT) return {};
    const auto& ep = RuntimeConfig::Instance().proxy;
    return "（请确认本地代理已启动且端口匹配 " + ep.host + ":" + std::to_string(ep.port) + "）";
}

static bool AllowLog(std::atomic<int>& count, int limit, const char* message, bool warning) {
    const int n = count.fetch_add(1, std::memory_order_relaxed);
    if (n < limit) return true;
    if (n == limit) {
        if (warning) RuntimeLog::Warn(message);
        else RuntimeLog::Info(message);
    }
    return RuntimeLog::IsLevelEnabled(LogSeverity::Debug);
}

bool AllowRouteInfoLog() {
    static std::atomic<int> count{0};
    return AllowLog(count, 200, "路由日志达到限流阈值，后续仅在 debug 级别输出", false);
}

bool AllowUdpBlockLog() {
    static std::atomic<int> count{0};
    return AllowLog(count, 20, "UDP 策略阻断日志已折叠，后续仅在 debug 级别输出", true);
}

bool AllowUdpFailLog() {
    static std::atomic<int> count{0};
    return AllowLog(count, 20, "UDP 代理失败日志已折叠，后续仅在 debug 级别输出", true);
}

UdpDisposition EffectiveUdpDisposition(const RuntimeConfig& cfg) {
    return ResolveUdpDisposition(cfg.policy.udpMode, cfg.proxy.protocol, cfg.policy.udpFallback);
}

std::string FormatUdpPolicyInfo(const RuntimeConfig& cfg) {
    return "udp=" + cfg.policy.udpMode + "->" + UdpDispositionLabel(EffectiveUdpDisposition(cfg));
}

bool IsUdpBlockBypassed(const RuntimeConfig& cfg, const sockaddr* dst, bool hasPort, uint16_t dstPort) {
    if (!dst) return false;
    const int saLen = dst->sa_family == AF_INET
        ? static_cast<int>(sizeof(sockaddr_in))
        : (dst->sa_family == AF_INET6 ? static_cast<int>(sizeof(sockaddr_in6)) : static_cast<int>(sizeof(sockaddr)));
    if (net::IsLoopbackEndpoint(dst, saLen) || (hasPort && dstPort == 53)) return true;

    const RouteVerdict verdict = cfg.policy.EvaluateEndpoint("", dst, dstPort, "udp");
    return verdict.matchedRule && verdict.action == "direct";
}

void LogRuntimeSummaryOnce() {
    std::call_once(g_summaryOnce, []() {
        const auto& cfg = RuntimeConfig::Instance();
        RuntimeLog::Info(
            "运行时摘要: host=" + CurrentProcessLeafName() +
            ", proxy=" + cfg.proxy.protocol + "://" + cfg.proxy.host + ":" + std::to_string(cfg.proxy.port) +
            ", fake_ip=" + (cfg.fakeIp.enabled ? cfg.fakeIp.cidr : std::string("off")) +
            ", " + FormatUdpPolicyInfo(cfg) +
            ", ipv6=" + cfg.policy.ipv6Mode +
            ", dns=" + cfg.policy.dnsMode);
        if (cfg.diagnosticsIpProbe) {
            StartExitIpProbeOnce();
        }
    });
}

void StoreConnectExPending(LPOVERLAPPED ovl, const PendingConnectEx& ctx) {
    std::lock_guard<std::mutex> lock(State().connectExPendingMu);
    const ULONGLONG now = GetTickCount64();
    for (auto it = State().connectExPending.begin(); it != State().connectExPending.end();) {
        if (now - it->second.createdTick > kPendingConnectExTtlMs) {
            it = State().connectExPending.erase(it);
        } else {
            ++it;
        }
    }
    PendingConnectEx entry = ctx;
    entry.createdTick = now;
    State().connectExPending[ovl] = std::move(entry);
}

bool TakeConnectExPending(LPOVERLAPPED ovl, PendingConnectEx* out) {
    std::lock_guard<std::mutex> lock(State().connectExPendingMu);
    const auto it = State().connectExPending.find(ovl);
    if (it == State().connectExPending.end()) return false;
    if (out) *out = std::move(it->second);
    State().connectExPending.erase(it);
    return true;
}

void DiscardConnectExPending(LPOVERLAPPED ovl) {
    if (!ovl) return;
    std::lock_guard<std::mutex> lock(State().connectExPendingMu);
    State().connectExPending.erase(ovl);
}

bool FinalizeConnectExSocket(SOCKET s) {
    setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
    int soErr = 0;
    int len = sizeof(soErr);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len) == 0 && soErr != 0) {
        WSASetLastError(soErr);
        return false;
    }
    return true;
}

bool CompleteConnectExOverlapped(LPOVERLAPPED ovl, DWORD* bytesSentOut) {
    if (bytesSentOut) *bytesSentOut = 0;
    PendingConnectEx ctx{};
    if (!TakeConnectExPending(ovl, &ctx)) return true;
    if (!FinalizeConnectExSocket(ctx.sock)) return false;

    const auto& cfg = RuntimeConfig::Instance();
    if (ctx.isUdp) {
        MarkUdpRelayConnectedFlag(ctx.sock);
        SetUdpDefaultTarget(ctx.sock, ctx.host, ctx.port);
    } else if (!ExecuteUpstreamTcpHandshake(ctx.sock, ctx.host, ctx.port)) {
        return false;
    }
    if (!ctx.initialBuf || !ctx.initialLen) return true;

    if (ctx.isUdp) {
        std::vector<uint8_t> dgram;
        if (!udp_relay::EncodeDatagram(ctx.host, ctx.port,
                reinterpret_cast<const uint8_t*>(ctx.initialBuf), ctx.initialLen, &dgram)) {
            WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        if (!SendUdpBufferWithRetry(ctx.sock, dgram.data(), static_cast<int>(dgram.size()), 0, cfg.timeouts.sendMs)) return false;
    } else if (!net::SendExact(ctx.sock, ctx.initialBuf, static_cast<int>(ctx.initialLen), cfg.timeouts.sendMs)) {
        return false;
    }
    if (ctx.bytesSentPtr) *ctx.bytesSentPtr = ctx.initialLen;
    if (bytesSentOut) *bytesSentOut = ctx.initialLen;
    return true;
}

} // namespace codex_proxy::intercept
