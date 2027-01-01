#include "InterceptState.hpp"

#include <cstring>

namespace codex_proxy::intercept {

namespace {

size_t TotalWsaBufBytes(const WSABUF* bufs, DWORD count) {
    size_t sum = 0;
    if (!bufs) return 0;
    for (DWORD i = 0; i < count; ++i) sum += bufs[i].len;
    return sum;
}

size_t ScatterCopyToWsaBufs(const uint8_t* src, size_t srcLen, WSABUF* dst, DWORD dstCount) {
    if (!src || srcLen == 0 || !dst || dstCount == 0) return 0;
    size_t offset = 0;
    for (DWORD i = 0; i < dstCount && offset < srcLen; ++i) {
        if (!dst[i].buf || dst[i].len == 0) continue;
        const size_t chunk = (srcLen - offset < dst[i].len) ? (srcLen - offset) : static_cast<size_t>(dst[i].len);
        std::memcpy(dst[i].buf, src + offset, chunk);
        offset += chunk;
    }
    return offset;
}

bool WriteSenderAddr(sockaddr* userFrom, LPINT userFromLen, const sockaddr_storage& src, int srcLen) {
    if (!userFromLen) return false;
    if (!userFrom) {
        *userFromLen = srcLen;
        return true;
    }
    if (*userFromLen < srcLen) {
        *userFromLen = srcLen;
        return false;
    }
    if (srcLen > 0) {
        std::memcpy(userFrom, &src, static_cast<size_t>(srcLen));
        *userFromLen = srcLen;
    } else {
        *userFromLen = 0;
    }
    return true;
}

void ReportUdpAssociateUnavailable(const char* detail) {
    if (!State().udpBackoff.NoteFailure(GetTickCount64())) return;
    RuntimeLog::Warn(
        std::string("SOCKS5 UDP 暂不可用（") + detail + "），60 秒内跳过重试并按 udp_fallback=" +
        RuntimeConfig::Instance().policy.udpFallback + " 处理");
}

void CALLBACK OnUdpAsyncCompletion(DWORD err, DWORD transferred, LPWSAOVERLAPPED ovl, DWORD flags) {
    LPWSAOVERLAPPED_COMPLETION_ROUTINE userCb = nullptr;
    DWORD userBytes = transferred;
    if (ovl) {
        {
            std::lock_guard<std::mutex> lock(State().udpAsyncMu);
            if (const auto it = State().udpAsyncSends.find(ovl); it != State().udpAsyncSends.end() && it->second) {
                userCb = it->second->userRoutine;
            } else if (const auto itR = State().udpAsyncRecvs.find(ovl); itR != State().udpAsyncRecvs.end() && itR->second) {
                userCb = itR->second->userRoutine;
            }
        }
        if (err == 0) CompleteUdpOverlapped(ovl, transferred, &userBytes);
        else DiscardUdpAsyncOverlapped(ovl);
    }
    if (userCb) userCb(err, userBytes, ovl, flags);
}

bool IsUdpProxySocket(SOCKET s) {
    const auto& cfg = RuntimeConfig::Instance();
    if (cfg.proxy.port == 0 || EffectiveUdpDisposition(cfg) != UdpDisposition::Proxy) return false;
    int soType = 0;
    return QuerySocketType(s, &soType) && soType == SOCK_DGRAM;
}

int SocketLocalFamily(SOCKET s) {
    sockaddr_storage local{};
    int len = sizeof(local);
    return getsockname(s, reinterpret_cast<sockaddr*>(&local), &len) == 0 ? static_cast<int>(local.ss_family) : AF_INET;
}

} // namespace

bool SendUdpBufferWithRetry(SOCKET s, const uint8_t* data, int len, int flags, int timeoutMs) {
    if (!data || len <= 0) return true;
    auto origSend = State().orig.send;
    if (!origSend) {
        WSASetLastError(WSAEINVAL);
        return false;
    }
    while (true) {
        const int sent = origSend(s, reinterpret_cast<const char*>(data), len, flags);
        if (sent == len) return true;
        if (sent > 0) {
            WSASetLastError(WSAEMSGSIZE);
            return false;
        }
        const int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            if (!net::PollSocketReady(s, true, timeoutMs)) return false;
            continue;
        }
        WSASetLastError(err);
        return false;
    }
}

void DiscardUdpAsyncOverlapped(LPWSAOVERLAPPED ovl) {
    if (!ovl) return;
    std::lock_guard<std::mutex> lock(State().udpAsyncMu);
    State().udpAsyncSends.erase(ovl);
    State().udpAsyncRecvs.erase(ovl);
}

void CleanupUdpSocketState(SOCKET s) {
    SOCKET ctrl = INVALID_SOCKET;
    {
        std::lock_guard<std::mutex> lock(State().udpRelayMu);
        const auto it = State().udpRelays.find(s);
        if (it != State().udpRelays.end()) {
            ctrl = it->second.controlSock;
            State().udpRelays.erase(it);
        }
    }
    if (ctrl != INVALID_SOCKET) CloseSocketRaw(ctrl);

    std::lock_guard<std::mutex> lock(State().udpAsyncMu);
    for (auto it = State().udpAsyncSends.begin(); it != State().udpAsyncSends.end();) {
        if (it->second && it->second->sock == s) it = State().udpAsyncSends.erase(it);
        else ++it;
    }
    for (auto it = State().udpAsyncRecvs.begin(); it != State().udpAsyncRecvs.end();) {
        if (it->second && it->second->sock == s) it = State().udpAsyncRecvs.erase(it);
        else ++it;
    }
}

bool QueryUdpDefaultTarget(SOCKET s, std::string* hostOut, uint16_t* portOut) {
    std::lock_guard<std::mutex> lock(State().udpRelayMu);
    const auto it = State().udpRelays.find(s);
    if (it == State().udpRelays.end() || !it->second.defaultPort) return false;
    if (hostOut) *hostOut = it->second.defaultHost;
    if (portOut) *portOut = it->second.defaultPort;
    return true;
}

void SetUdpDefaultTarget(SOCKET s, const std::string& host, uint16_t port) {
    if (s == INVALID_SOCKET || host.empty() || port == 0) return;
    std::lock_guard<std::mutex> lock(State().udpRelayMu);
    const auto it = State().udpRelays.find(s);
    if (it == State().udpRelays.end()) return;
    it->second.SetTarget(host, port);
}

bool QueryUdpRelayEndpoint(SOCKET s, sockaddr_storage* out, int* outLen) {
    if (!out || !outLen) return false;
    std::lock_guard<std::mutex> lock(State().udpRelayMu);
    const auto it = State().udpRelays.find(s);
    if (it == State().udpRelays.end() || it->second.relayAddrLen <= 0) return false;
    *out = it->second.relayAddr;
    *outLen = it->second.relayAddrLen;
    return true;
}

void MarkUdpRelayConnectedFlag(SOCKET s) {
    std::lock_guard<std::mutex> lock(State().udpRelayMu);
    if (const auto it = State().udpRelays.find(s); it != State().udpRelays.end()) {
        it->second.relayConnected = true;
    }
}

bool ShouldProxyUdpDestination(const sockaddr* sa, const std::string& host, uint16_t port) {
    const auto& cfg = RuntimeConfig::Instance();
    if (cfg.proxy.port == 0 || EffectiveUdpDisposition(cfg) != UdpDisposition::Proxy) return false;
    const int saLen = sa && sa->sa_family == AF_INET6 ? static_cast<int>(sizeof(sockaddr_in6))
                                                      : static_cast<int>(sizeof(sockaddr_in));
    if (net::IsLoopbackEndpoint(sa, saLen) || net::IsLoopbackHostname(host)) return false;
    if (port == 53 && cfg.policy.dnsMode == "direct") return false;
    if (!cfg.policy.IsPortPermitted(port)) return false;
    if (sa && sa->sa_family == AF_INET6 &&
        !IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr) &&
        cfg.policy.ipv6Mode != "proxy") {
        return false;
    }

    const RouteVerdict verdict = cfg.policy.EvaluateEndpoint(host, sa, port, "udp");
    return verdict.action != "direct";
}

bool EnsureUdpRelaySession(SOCKET udpSock, int family, const std::string& defaultHost, uint16_t defaultPort, bool connectNow) {
    const auto& cfg = RuntimeConfig::Instance();
    if (udpSock == INVALID_SOCKET || cfg.proxy.port == 0) {
        WSASetLastError(WSAEINVAL);
        return false;
    }
    if (cfg.proxy.protocol != "socks5") {
        WSASetLastError(WSAEACCES);
        return false;
    }

    bool needInit = false;
    {
        std::lock_guard<std::mutex> lock(State().udpRelayMu);
        const auto it = State().udpRelays.find(udpSock);
        needInit = it == State().udpRelays.end();
        if (!needInit) it->second.SetTarget(defaultHost, defaultPort);
    }

    if (needInit) {
        const ULONGLONG now = GetTickCount64();
        if (State().udpBackoff.IsCoolingDown(now)) {
            WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        SOCKET ctrl = ConnectControlTcpToUpstream(cfg.proxy);
        if (ctrl == INVALID_SOCKET) {
            ReportUdpAssociateUnavailable("无法连接代理服务器");
            WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        udp_relay::AssociateSession session{};
        if (!udp_relay::EstablishAssociate(ctrl, nullptr, 0, &session)) {
            CloseSocketRaw(ctrl);
            ReportUdpAssociateUnavailable("上游拒绝或不支持 UDP ASSOCIATE");
            WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        State().udpBackoff.NoteSuccess();

        bool inserted;
        {
            std::lock_guard<std::mutex> lock(State().udpRelayMu);
            auto result = State().udpRelays.try_emplace(udpSock);
            inserted = result.second;
            auto& entry = result.first->second;
            if (inserted) {
                entry.controlSock = ctrl;
                entry.relayAddr = session.relayEndpoint;
                entry.relayAddrLen = session.relayEndpointLen;
            }
            entry.SetTarget(defaultHost, defaultPort);
        }
        if (!inserted) CloseSocketRaw(ctrl);
    }

    if (!connectNow) return true;

    sockaddr_storage adapted{};
    int adaptedLen = 0;
    {
        std::lock_guard<std::mutex> lock(State().udpRelayMu);
        const auto it = State().udpRelays.find(udpSock);
        if (it == State().udpRelays.end()) {
            WSASetLastError(WSAECONNREFUSED);
            return false;
        }
        if (it->second.relayConnected) return true;
        if (!AdaptEndpoint(reinterpret_cast<const sockaddr*>(&it->second.relayAddr),
                           it->second.relayAddrLen, family, adapted, adaptedLen)) {
            WSASetLastError(WSAEAFNOSUPPORT);
            return false;
        }
    }

    if (adapted.ss_family == AF_INET6 &&
        !EnsureV4MappedDualStack(udpSock, *reinterpret_cast<const sockaddr_in6*>(&adapted))) {
        return false;
    }

    const int rc = State().orig.connect
        ? State().orig.connect(udpSock, reinterpret_cast<const sockaddr*>(&adapted), adaptedLen)
        : connect(udpSock, reinterpret_cast<const sockaddr*>(&adapted), adaptedLen);
    if (rc != 0 && WSAGetLastError() != WSAEISCONN) {
        const int err = WSAGetLastError();
        if (AllowUdpFailLog()) {
            RuntimeLog::Error("UDP 代理: 连接 relay 失败, relay=" + FormatSockaddr(reinterpret_cast<const sockaddr*>(&adapted)) +
                              ", wsa=" + std::to_string(err));
        }
        WSASetLastError(err);
        return false;
    }

    MarkUdpRelayConnectedFlag(udpSock);
    return true;
}

bool CompleteUdpOverlapped(LPWSAOVERLAPPED ovl, DWORD wireBytes, DWORD* userBytesOut) {
    if (!ovl) return false;

    std::shared_ptr<UdpAsyncSend> sendCtx;
    std::shared_ptr<UdpAsyncRecv> recvCtx;
    {
        std::lock_guard<std::mutex> lock(State().udpAsyncMu);
        if (auto it = State().udpAsyncSends.find(ovl); it != State().udpAsyncSends.end()) {
            sendCtx = std::move(it->second);
            State().udpAsyncSends.erase(it);
        } else if (auto itR = State().udpAsyncRecvs.find(ovl); itR != State().udpAsyncRecvs.end()) {
            recvCtx = std::move(itR->second);
            State().udpAsyncRecvs.erase(itR);
        }
    }

    if (sendCtx) {
        if (sendCtx->userSentPtr) *sendCtx->userSentPtr = sendCtx->payloadBytes;
        if (userBytesOut) *userBytesOut = sendCtx->payloadBytes;
        return true;
    }
    if (!recvCtx) return false;

    DWORD copied = 0;
    if (wireBytes > 0 && wireBytes <= recvCtx->wireBuffer.size()) {
        udp_relay::DecodedDatagram dec{};
        if (udp_relay::DecodeDatagram(recvCtx->wireBuffer.data(), wireBytes, &dec)) {
            copied = static_cast<DWORD>(ScatterCopyToWsaBufs(dec.payload, dec.payloadLen,
                recvCtx->userBufs.data(), static_cast<DWORD>(recvCtx->userBufs.size())));
            if (recvCtx->userFromLen) {
                if (dec.sourceAddrLen > 0) WriteSenderAddr(recvCtx->userFrom, recvCtx->userFromLen, dec.sourceAddr, dec.sourceAddrLen);
                else *recvCtx->userFromLen = 0;
            }
        }
    }
    if (recvCtx->userRecvdPtr) *recvCtx->userRecvdPtr = copied;
    if (userBytesOut) *userBytesOut = copied;
    return true;
}

int RouteUdpConnect(SOCKET s, const sockaddr* sa, int saLen, bool viaWsa) {
    std::string host;
    uint16_t port = 0;
    if (!ResolveOriginalDestination(sa, &host, &port) || !ShouldProxyUdpDestination(sa, host, port)) {
        return CallOrigConnect(s, sa, saLen, viaWsa);
    }
    const auto& cfg = RuntimeConfig::Instance();
    if (!EnsureUdpRelaySession(s, sa->sa_family, host, port, true)) {
        if (cfg.policy.udpFallback == "direct") {
            CleanupUdpSocketState(s);
            return CallOrigConnect(s, sa, saLen, viaWsa);
        }
        return SOCKET_ERROR;
    }
    return 0;
}

BOOL RouteUdpConnectEx(
    SOCKET s, const sockaddr* sa, int saLen, PVOID sendBuf, DWORD sendLen,
    LPDWORD bytesSent, LPOVERLAPPED ovl, LPFN_CONNECTEX origFn) {
    std::string host;
    uint16_t port = 0;
    if (!ResolveOriginalDestination(sa, &host, &port) || !ShouldProxyUdpDestination(sa, host, port)) {
        return origFn(s, sa, saLen, sendBuf, sendLen, bytesSent, ovl);
    }
    const auto& cfg = RuntimeConfig::Instance();
    auto fallbackOrFail = [&]() -> BOOL {
        if (cfg.policy.udpFallback == "direct") {
            CleanupUdpSocketState(s);
            return origFn(s, sa, saLen, sendBuf, sendLen, bytesSent, ovl);
        }
        return FALSE;
    };

    if (!EnsureUdpRelaySession(s, sa->sa_family, host, port, false)) return fallbackOrFail();
    sockaddr_storage rawRelay{}, adapted{};
    int rawLen = 0, adaptedLen = 0;
    if (!QueryUdpRelayEndpoint(s, &rawRelay, &rawLen) ||
        !AdaptEndpoint(reinterpret_cast<const sockaddr*>(&rawRelay), rawLen, sa->sa_family, adapted, adaptedLen)) {
        WSASetLastError(WSAEAFNOSUPPORT);
        return fallbackOrFail();
    }
    if (adapted.ss_family == AF_INET6 &&
        !EnsureV4MappedDualStack(s, *reinterpret_cast<const sockaddr_in6*>(&adapted))) {
        return fallbackOrFail();
    }

    DWORD dummy = 0;
    const BOOL ok = origFn(s, reinterpret_cast<const sockaddr*>(&adapted), adaptedLen,
                           nullptr, 0, bytesSent ? bytesSent : &dummy, ovl);
    if (!ok) {
        const int err = WSAGetLastError();
        if (err == WSA_IO_PENDING) {
            if (ovl) StoreConnectExPending(ovl, {s, host, port, static_cast<const char*>(sendBuf), sendLen, bytesSent, true});
            return FALSE;
        }
        WSASetLastError(err);
        return fallbackOrFail();
    }

    FinalizeConnectExSocket(s);
    MarkUdpRelayConnectedFlag(s);
    SetUdpDefaultTarget(s, host, port);
    if (sendBuf && sendLen > 0) {
        std::vector<uint8_t> dgram;
        if (!udp_relay::EncodeDatagram(host, port, static_cast<const uint8_t*>(sendBuf), sendLen, &dgram) ||
            !SendUdpBufferWithRetry(s, dgram.data(), static_cast<int>(dgram.size()), 0, cfg.timeouts.sendMs)) {
            return FALSE;
        }
        if (bytesSent) *bytesSent = sendLen;
    } else if (bytesSent) {
        *bytesSent = 0;
    }
    return TRUE;
}

int WSAAPI DetourSend(SOCKET s, const char* buf, int len, int flags) {
    if (IsLocalBypass(s)) return State().orig.send(s, buf, len, flags);
    if (IsUdpProxySocket(s)) {
        std::string host;
        uint16_t port = 0;
        if (QueryUdpDefaultTarget(s, &host, &port) && !host.empty() && port != 0) {
            if (!EnsureUdpRelaySession(s, SocketLocalFamily(s), host, port, true)) return SOCKET_ERROR;
            std::vector<uint8_t> dgram;
            if (!udp_relay::EncodeDatagram(host, port, reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(len), &dgram)) {
                WSASetLastError(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
            if (!SendUdpBufferWithRetry(s, dgram.data(), static_cast<int>(dgram.size()), flags,
                                        RuntimeConfig::Instance().timeouts.sendMs)) {
                return SOCKET_ERROR;
            }
            net::PacketTrace::Record("SEND", s, buf, len);
            return len;
        }
    }
    net::PacketTrace::Record("SEND", s, buf, len);
    return State().orig.send(s, buf, len, flags);
}

namespace {

bool HasUdpRelay(SOCKET s) {
    if (!IsUdpProxySocket(s)) return false;
    std::lock_guard<std::mutex> lock(State().udpRelayMu);
    const auto it = State().udpRelays.find(s);
    return it != State().udpRelays.end() && it->second.relayAddrLen > 0;
}

int IoError(int error) {
    WSASetLastError(error);
    return SOCKET_ERROR;
}

int PendingOrFailed(LPWSAOVERLAPPED ovl, LPDWORD count) {
    const int error = WSAGetLastError();
    if (error != WSA_IO_PENDING) DiscardUdpAsyncOverlapped(ovl);
    else if (count) *count = 0;
    return IoError(error);
}

int SendBuffers(SOCKET s, const std::string& host, uint16_t port, LPWSABUF bufs, DWORD count,
                LPDWORD sent, DWORD flags, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!bufs && count) return IoError(WSAEFAULT);
    UdpAsyncSend local;
    auto pending = ovl ? std::make_shared<UdpAsyncSend>() : nullptr;
    auto& ctx = ovl ? *pending : local;
    if (!udp_relay::EncodeDatagram(host, port, nullptr, 0, &ctx.headerBytes)) return IoError(WSAECONNREFUSED);
    ctx.sock = s;
    ctx.payloadBytes = static_cast<DWORD>(TotalWsaBufBytes(bufs, count));
    ctx.userSentPtr = sent;
    ctx.userRoutine = cb;
    auto& scatter = ctx.scatterBufs;
    scatter.reserve(size_t(count) + 1);
    scatter.push_back({static_cast<ULONG>(ctx.headerBytes.size()), reinterpret_cast<char*>(ctx.headerBytes.data())});
    if (count) scatter.insert(scatter.end(), bufs, bufs + count);
    if (ovl) {
        std::lock_guard<std::mutex> lock(State().udpAsyncMu);
        State().udpAsyncSends[ovl] = pending;
    }
    const auto routine = ovl && cb ? OnUdpAsyncCompletion : nullptr;
    const auto n = static_cast<DWORD>(scatter.size());
    const auto& api = State().orig;
    const int rc = api.wsaSend
        ? api.wsaSend(s, scatter.data(), n, sent, flags, ovl, routine)
        : api.wsaSendTo(s, scatter.data(), n, sent, flags, nullptr, 0, ovl, routine);
    if (rc == SOCKET_ERROR && ovl) return PendingOrFailed(ovl, sent);
    if (rc == 0 && sent) *sent = ctx.payloadBytes;
    return rc;
}

int DeliverDatagram(const uint8_t* wire, size_t bytes, LPWSABUF bufs, DWORD count, LPDWORD received,
                    sockaddr* from, LPINT fromLen) {
    udp_relay::DecodedDatagram dec{};
    if (!udp_relay::DecodeDatagram(wire, bytes, &dec)) return IoError(WSAECONNRESET);
    const size_t copied = ScatterCopyToWsaBufs(dec.payload, dec.payloadLen, bufs, count);
    if (received) *received = static_cast<DWORD>(copied);
    if (fromLen) WriteSenderAddr(from, fromLen, dec.sourceAddr, dec.sourceAddrLen);
    return copied == dec.payloadLen ? 0 : IoError(WSAEMSGSIZE);
}

int ReceiveBuffers(SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags,
                   bool withSource, sockaddr* from, LPINT fromLen, LPWSAOVERLAPPED ovl,
                   LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!bufs && count) return IoError(WSAEFAULT);
    UdpAsyncRecv local;
    auto pending = ovl ? std::make_shared<UdpAsyncRecv>() : nullptr;
    auto& ctx = ovl ? *pending : local;
    ctx.sock = s;
    ctx.wireBuffer.resize(std::min<size_t>(TotalWsaBufBytes(bufs, count), 65535) + udp_relay::kMaxDatagramHeaderBytes);
    // Winsock captures WSABUF descriptors at submission. The application only
    // needs to retain the backing data until the asynchronous receive finishes.
    if (ovl && count) ctx.userBufs.assign(bufs, bufs + count);
    ctx.userRecvdPtr = recvd;
    ctx.userFrom = from;
    ctx.userFromLen = fromLen;
    ctx.userRoutine = cb;
    if (ovl) {
        std::lock_guard<std::mutex> lock(State().udpAsyncMu);
        State().udpAsyncRecvs[ovl] = pending;
    }
    WSABUF wire{static_cast<ULONG>(ctx.wireBuffer.size()), reinterpret_cast<char*>(ctx.wireBuffer.data())};
    DWORD got = 0;
    auto* bytes = ovl ? recvd : &got;
    const auto routine = ovl && cb ? OnUdpAsyncCompletion : nullptr;
    const int rc = withSource
        ? State().orig.wsaRecvFrom(s, &wire, 1, bytes, flags, reinterpret_cast<sockaddr*>(&ctx.relayFrom),
                                   &ctx.relayFromLen, ovl, routine)
        : State().orig.wsaRecv(s, &wire, 1, bytes, flags, ovl, routine);
    if (rc == SOCKET_ERROR) return ovl ? PendingOrFailed(ovl, recvd) : rc;
    if (!ovl) return DeliverDatagram(ctx.wireBuffer.data(), got, bufs, count, recvd, from, fromLen);
    // A requested completion routine runs on the submitting thread's next
    // alertable wait, even when Winsock reports immediate success.
    if (recvd && !cb) CompleteUdpOverlapped(ovl, *recvd, recvd);
    return rc;
}

int ReceivePacket(SOCKET s, char* buf, int len, int flags, bool withSource, sockaddr* from, int* fromLen) {
    if (len < 0 || (!buf && len > 0)) return IoError(WSAEFAULT);
    std::vector<uint8_t> wire(std::min(len, 65535) + udp_relay::kMaxDatagramHeaderBytes);
    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    auto* data = reinterpret_cast<char*>(wire.data());
    const auto cap = static_cast<int>(wire.size());
    const int n = withSource
        ? State().orig.recvFrom(s, data, cap, flags, reinterpret_cast<sockaddr*>(&peer), &peerLen)
        : State().orig.recv(s, data, cap, flags);
    if (n <= 0) return n;
    WSABUF dst{static_cast<ULONG>(len), buf};
    DWORD copied = 0;
    if (DeliverDatagram(wire.data(), n, &dst, 1, &copied, from, fromLen)) return SOCKET_ERROR;
    return static_cast<int>(copied);
}

enum class SendRoute { Direct, Relay, Failed };

SendRoute PrepareSendTo(SOCKET s, const sockaddr* to, int toLen, LPDWORD sent, const char* label,
                        std::string& host, uint16_t& port) {
    if (to) {
        if (toLen < int(sizeof(to->sa_family)) ||
            (to->sa_family == AF_INET && toLen < int(sizeof(sockaddr_in))) ||
            (to->sa_family == AF_INET6 && toLen < int(sizeof(sockaddr_in6)))) {
            WSASetLastError(WSAEFAULT);
            return SendRoute::Failed;
        }
        const bool loopback = net::IsLoopbackEndpoint(to, toLen);
        MarkLocalBypass(s, loopback);
        if (loopback) {
            CleanupUdpSocketState(s);
            return SendRoute::Direct;
        }
    } else if (IsLocalBypass(s)) return SendRoute::Direct;

    const auto& cfg = RuntimeConfig::Instance();
    int type = 0;
    if (!cfg.proxy.port || !QuerySocketType(s, &type) || type != SOCK_DGRAM) return SendRoute::Direct;
    const auto disp = EffectiveUdpDisposition(cfg);
    if (disp == UdpDisposition::Direct) return SendRoute::Direct;
    sockaddr_storage peer{};
    int peerLen = sizeof(peer);
    if (!to && getpeername(s, reinterpret_cast<sockaddr*>(&peer), &peerLen) == 0)
        to = reinterpret_cast<const sockaddr*>(&peer);

    if (disp == UdpDisposition::Block) {
        const bool hasPort = ExtractPortFromSockaddr(to, &port);
        if (IsUdpBlockBypassed(cfg, to, hasPort, port)) return SendRoute::Direct;
        if (sent) *sent = 0;
        if (AllowUdpBlockLog()) RuntimeLog::Warn(std::string(label) + ": 阻断 UDP(" + FormatUdpPolicyInfo(cfg) + ")");
        WSASetLastError(WSAEACCES);
        return SendRoute::Failed;
    }
    const bool resolved = to ? ResolveOriginalDestination(to, &host, &port) : QueryUdpDefaultTarget(s, &host, &port);
    if (!resolved || host.empty() || !port) {
        WSASetLastError(to ? WSAEINVAL : WSAEDESTADDRREQ);
        return SendRoute::Failed;
    }
    if (to && !ShouldProxyUdpDestination(to, host, port)) return SendRoute::Direct;
    if (!EnsureUdpRelaySession(s, to ? to->sa_family : SocketLocalFamily(s), host, port, true)) {
        if (cfg.policy.udpFallback != "direct" || !to) return SendRoute::Failed;
        CleanupUdpSocketState(s);
        return SendRoute::Direct;
    }
    SetUdpDefaultTarget(s, host, port);
    return SendRoute::Relay;
}

} // namespace

int WSAAPI DetourRecv(SOCKET s, char* buf, int len, int flags) {
    if (IsLocalBypass(s)) return State().orig.recv(s, buf, len, flags);
    const int n = HasUdpRelay(s) ? ReceivePacket(s, buf, len, flags, false, nullptr, nullptr)
                                 : State().orig.recv(s, buf, len, flags);
    if (n > 0) net::PacketTrace::Record("RECV", s, buf, n);
    return n;
}

int WSAAPI DetourWsaSend(
    SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags,
    LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (IsLocalBypass(s)) return State().orig.wsaSend(s, bufs, count, sent, flags, ovl, cb);
    if (bufs && count) net::PacketTrace::Record("SEND", s, bufs[0].buf, static_cast<int>(bufs[0].len));
    std::string host;
    uint16_t port = 0;
    if (IsUdpProxySocket(s) && QueryUdpDefaultTarget(s, &host, &port) && !host.empty() && port) {
        if (!EnsureUdpRelaySession(s, SocketLocalFamily(s), host, port, true)) return SOCKET_ERROR;
        return SendBuffers(s, host, port, bufs, count, sent, flags, ovl, cb);
    }
    return State().orig.wsaSend(s, bufs, count, sent, flags, ovl, cb);
}

int WSAAPI DetourWsaRecv(
    SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags,
    LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (IsLocalBypass(s)) return State().orig.wsaRecv(s, bufs, count, recvd, flags, ovl, cb);
    if (HasUdpRelay(s)) return ReceiveBuffers(s, bufs, count, recvd, flags, false, nullptr, nullptr, ovl, cb);
    const int rc = State().orig.wsaRecv(s, bufs, count, recvd, flags, ovl, cb);
    if (rc == 0 && recvd && *recvd && bufs && count)
        net::PacketTrace::Record("RECV", s, bufs[0].buf, static_cast<int>(std::min(*recvd, bufs[0].len)));
    return rc;
}

int WSAAPI DetourRecvFrom(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromLen) {
    if (!State().orig.recvFrom) return IoError(WSAEINVAL);
    if (!IsLocalBypass(s) && HasUdpRelay(s)) return ReceivePacket(s, buf, len, flags, true, from, fromLen);
    return State().orig.recvFrom(s, buf, len, flags, from, fromLen);
}

int WSAAPI DetourWsaRecvFrom(
    SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD recvd, LPDWORD flags,
    sockaddr* from, LPINT fromLen, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!State().orig.wsaRecvFrom) return IoError(WSAEINVAL);
    if (!IsLocalBypass(s) && HasUdpRelay(s))
        return ReceiveBuffers(s, bufs, count, recvd, flags, true, from, fromLen, ovl, cb);
    return State().orig.wsaRecvFrom(s, bufs, count, recvd, flags, from, fromLen, ovl, cb);
}

int WSAAPI DetourSendTo(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int toLen) {
    if (!State().orig.sendTo) return IoError(WSAEINVAL);
    std::string host;
    uint16_t port = 0;
    const auto route = PrepareSendTo(s, to, toLen, nullptr, "sendto", host, port);
    if (route == SendRoute::Direct) return State().orig.sendTo(s, buf, len, flags, to, toLen);
    if (route == SendRoute::Failed) return SOCKET_ERROR;
    if (len < 0 || (!buf && len)) return IoError(WSAEFAULT);
    std::vector<uint8_t> packet;
    if (!udp_relay::EncodeDatagram(host, port, reinterpret_cast<const uint8_t*>(buf), len, &packet))
        return IoError(WSAECONNREFUSED);
    const auto transmit = State().orig.send ? State().orig.send : send;
    return transmit(s, reinterpret_cast<const char*>(packet.data()), int(packet.size()), flags) == SOCKET_ERROR
        ? SOCKET_ERROR : len;
}

int WSAAPI DetourWsaSendTo(
    SOCKET s, LPWSABUF bufs, DWORD count, LPDWORD sent, DWORD flags,
    const sockaddr* to, int toLen, LPWSAOVERLAPPED ovl, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!State().orig.wsaSendTo) return IoError(WSAEINVAL);
    std::string host;
    uint16_t port = 0;
    const auto route = PrepareSendTo(s, to, toLen, sent, "WSASendTo", host, port);
    if (route == SendRoute::Direct) return State().orig.wsaSendTo(s, bufs, count, sent, flags, to, toLen, ovl, cb);
    if (route == SendRoute::Failed) return SOCKET_ERROR;
    return SendBuffers(s, host, port, bufs, count, sent, flags, ovl, cb);
}

} // namespace codex_proxy::intercept
