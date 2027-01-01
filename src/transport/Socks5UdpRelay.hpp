#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../core/RuntimeConfig.hpp"
#include "../core/RuntimeLog.hpp"
#include "NetPrimitives.hpp"
#include "UpstreamTunnel.hpp"

namespace codex_proxy::udp_relay {

constexpr size_t kMaxDatagramHeaderBytes = 262;

struct AssociateSession {
    SOCKET controlSocket = INVALID_SOCKET;
    sockaddr_storage relayEndpoint{};
    int relayEndpointLen = 0;
};

struct DecodedDatagram {
    sockaddr_storage sourceAddr{};
    int sourceAddrLen = 0;
    const uint8_t* payload = nullptr;
    size_t payloadLen = 0;
};

// The port already has network byte order on the wire.
inline int DecodeEndpoint(uint8_t type, const uint8_t* bytes, sockaddr_storage& dest) {
    if (type == tunnel::socks5_proto::kAddrIpv4) {
        auto& a = reinterpret_cast<sockaddr_in&>(dest);
        a.sin_family = AF_INET;
        std::memcpy(&a.sin_addr, bytes, 4);
        std::memcpy(&a.sin_port, bytes + 4, 2);
        return sizeof(a);
    }
    if (type == tunnel::socks5_proto::kAddrIpv6) {
        auto& a = reinterpret_cast<sockaddr_in6&>(dest);
        a.sin6_family = AF_INET6;
        std::memcpy(&a.sin6_addr, bytes, 16);
        std::memcpy(&a.sin6_port, bytes + 16, 2);
        return sizeof(a);
    }
    return 0;
}

inline bool EstablishAssociate(SOCKET tcpControl, const sockaddr* localBind, int localBindLen, AssociateSession* out) {
    if (!out) return false;
    out->controlSocket = tcpControl;
    out->relayEndpointLen = 0;
    std::memset(&out->relayEndpoint, 0, sizeof(out->relayEndpoint));

    const auto& cfg = RuntimeConfig::Instance();
    const int sendMs = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.sendMs);
    const int recvMs = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.recvMs);

    if (!tunnel::NegotiateSocks5Auth(tcpControl, cfg.proxy, sendMs, recvMs, "SOCKS5 UDP")) {
        return false;
    }

    // The longest ASSOCIATE request is an IPv6 endpoint (4 + 16 + 2).
    uint8_t req[22] = {tunnel::socks5_proto::kVersion, tunnel::socks5_proto::kCmdUdpAssociate,
                       0, tunnel::socks5_proto::kAddrIpv4};
    int len = 10;
    if (localBind && localBind->sa_family == AF_INET && localBindLen >= int(sizeof(sockaddr_in))) {
        const auto& a = *reinterpret_cast<const sockaddr_in*>(localBind);
        std::memcpy(req + 4, &a.sin_addr, 4);
        std::memcpy(req + 8, &a.sin_port, 2);
    } else if (localBind && localBind->sa_family == AF_INET6 && localBindLen >= int(sizeof(sockaddr_in6))) {
        const auto& a = *reinterpret_cast<const sockaddr_in6*>(localBind);
        req[3] = tunnel::socks5_proto::kAddrIpv6;
        std::memcpy(req + 4, &a.sin6_addr, 16);
        std::memcpy(req + 20, &a.sin6_port, 2);
        len = sizeof(req);
    }
    if (!net::SendExact(tcpControl, req, len, sendMs)) {
        RuntimeLog::Error("SOCKS5 UDP: ASSOCIATE 请求发送失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }

    uint8_t hdr[4] = {};
    if (!net::RecvExact(tcpControl, hdr, 4, recvMs)) {
        RuntimeLog::Error("SOCKS5 UDP: ASSOCIATE 响应头读取失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }
    if (hdr[0] != tunnel::socks5_proto::kVersion || hdr[1] != tunnel::socks5_proto::kReplyOk || hdr[2] != 0x00) {
        RuntimeLog::Error("SOCKS5 UDP: 服务端拒绝 UDP ASSOCIATE, rep=" + std::to_string(hdr[1]));
        return false;
    }

    tunnel::BoundAddress bound;
    if (!bound.Read(tcpControl, hdr[3], recvMs)) return false;
    sockaddr_storage relay{};
    int relayLen = 0;
    // Domain and unspecified relay addresses use the control peer's IP.
    if (hdr[3] != tunnel::socks5_proto::kAddrDomain &&
        std::any_of(bound.bytes, bound.bytes + bound.length, [](uint8_t b) { return b != 0; })) {
        relayLen = DecodeEndpoint(hdr[3], bound.bytes, relay);
    } else {
        relayLen = sizeof(relay);
        if (getpeername(tcpControl, reinterpret_cast<sockaddr*>(&relay), &relayLen) != 0) return false;
        const auto* port = bound.bytes + bound.length;
        if (relay.ss_family == AF_INET) std::memcpy(&reinterpret_cast<sockaddr_in&>(relay).sin_port, port, 2);
        else if (relay.ss_family == AF_INET6) std::memcpy(&reinterpret_cast<sockaddr_in6&>(relay).sin6_port, port, 2);
        else return false;
    }
    out->relayEndpoint = relay;
    out->relayEndpointLen = relayLen;
    return true;
}

inline bool EncodeDatagram(
    const std::string& host,
    uint16_t port,
    const uint8_t* payload,
    size_t payloadLen,
    std::vector<uint8_t>* outPacket) {
    if (!outPacket) return false;
    if (!payload && payloadLen) { outPacket->clear(); return false; }
    if (!tunnel::EncodeSocks5Header(host, port, 0, payloadLen, *outPacket)) return false;
    if (payload && payloadLen > 0) {
        outPacket->insert(outPacket->end(), payload, payload + payloadLen);
    }
    return true;
}

inline bool DecodeDatagram(const uint8_t* frame, size_t frameLen, DecodedDatagram* out) {
    if (!out) return false;
    *out = {};
    if (!frame || frameLen < 4) return false;
    if (frame[0] != 0x00 || frame[1] != 0x00 || frame[2] != 0x00) return false;

    const uint8_t atyp = frame[3];
    size_t cursor = 4;
    int size = tunnel::AddressBytes(atyp);
    if (atyp == tunnel::socks5_proto::kAddrDomain) {
        if (frameLen <= cursor || frame[cursor] == 0) return false;
        size = frame[cursor++];
    }
    if (size < 0 || frameLen - cursor < size_t(size + 2)) return false;
    out->sourceAddrLen = DecodeEndpoint(atyp, frame + cursor, out->sourceAddr);
    cursor += size + 2;
    out->payload = frame + cursor;
    out->payloadLen = frameLen - cursor;
    return true;
}

} // namespace codex_proxy::udp_relay
