#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdint>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "../core/RuntimeConfig.hpp"
#include "../core/RuntimeLog.hpp"
#include "NetPrimitives.hpp"

namespace codex_proxy::tunnel {

namespace socks5_proto {
constexpr uint8_t kVersion         = 0x05;
constexpr uint8_t kAuthNone        = 0x00;
constexpr uint8_t kAuthUserPass    = 0x02;
constexpr uint8_t kCmdConnect      = 0x01;
constexpr uint8_t kCmdUdpAssociate = 0x03;
constexpr uint8_t kAddrIpv4        = 0x01;
constexpr uint8_t kAddrDomain      = 0x03;
constexpr uint8_t kAddrIpv6        = 0x04;
constexpr uint8_t kReplyOk         = 0x00;
} // namespace socks5_proto

inline std::string EncodeBase64(std::string_view input) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out((input.size() + 2) / 3 * 4, '=');
    for (size_t i = 0, j = 0; i < input.size(); i += 3, j += 4) {
        const auto* p = reinterpret_cast<const uint8_t*>(input.data() + i);
        const auto left = input.size() - i;
        const uint32_t v = (p[0] << 16) | (left > 1 ? p[1] << 8 : 0) | (left > 2 ? p[2] : 0);
        out[j] = kAlphabet[v >> 18];
        out[j + 1] = kAlphabet[(v >> 12) & 63];
        if (left > 1) out[j + 2] = kAlphabet[(v >> 6) & 63];
        if (left > 2) out[j + 3] = kAlphabet[v & 63];
    }
    return out;
}

// CONNECT and UDP datagrams have the same ATYP, address and network-order port.
inline bool EncodeSocks5Header(const std::string& host, uint16_t port, uint8_t command,
                               size_t payloadBytes, std::vector<uint8_t>& packet) {
    packet.clear();
    if (host.empty() || host.size() > 255 || host.find('\0') != host.npos ||
        payloadBytes > packet.max_size() - 262) return false;
    in_addr v4{};
    in6_addr v6{};
    const auto* data = reinterpret_cast<const uint8_t*>(host.data());
    size_t length = host.size();
    uint8_t type = socks5_proto::kAddrDomain;
    if (host.front() >= '0' && host.front() <= '9' && inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        type = socks5_proto::kAddrIpv4;
        data = reinterpret_cast<const uint8_t*>(&v4);
        length = sizeof(v4);
    } else if (host.find(':') != host.npos && inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        type = socks5_proto::kAddrIpv6;
        data = reinterpret_cast<const uint8_t*>(&v6);
        length = sizeof(v6);
    }
    packet.reserve(7 + length + payloadBytes);
    packet.push_back(command ? socks5_proto::kVersion : 0);
    packet.push_back(command);
    packet.push_back(0);
    packet.push_back(type);
    if (type == socks5_proto::kAddrDomain) packet.push_back(static_cast<uint8_t>(length));
    packet.insert(packet.end(), data, data + length);
    packet.push_back(static_cast<uint8_t>(port >> 8));
    packet.push_back(static_cast<uint8_t>(port));
    return true;
}

inline const char* DescribeSocks5Reply(uint8_t code) {
    switch (code) {
        case 0x00: return "成功";
        case 0x01: return "通用代理失败";
        case 0x02: return "规则拒绝连接";
        case 0x03: return "网络不可达";
        case 0x04: return "目标主机不可达";
        case 0x05: return "目标拒绝连接";
        case 0x06: return "TTL 超时";
        case 0x07: return "不支持该命令";
        case 0x08: return "不支持该地址类型";
        default:   return "未知错误码";
    }
}

inline bool NegotiateSocks5Auth(
    SOCKET sock,
    const UpstreamEndpoint& endpoint,
    int sendMs,
    int recvMs,
    const char* tag = "SOCKS5") {
    const bool useCreds = endpoint.HasCredentials();
    uint8_t greeting[4] = {
        socks5_proto::kVersion,
        static_cast<uint8_t>(useCreds ? 2 : 1),
        socks5_proto::kAuthNone,
        socks5_proto::kAuthUserPass,
    };
    const int greetingLen = useCreds ? 4 : 3;

    if (!net::SendExact(sock, greeting, greetingLen, sendMs)) {
        RuntimeLog::Error(std::string(tag) + ": 认证握手发送失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }

    uint8_t choice[2] = {};
    if (!net::RecvExact(sock, choice, 2, recvMs)) {
        const int err = WSAGetLastError();
        const char* hint = (err == WSAETIMEDOUT || err == WSAECONNRESET)
            ? "（端口可能为 HTTP 代理而非 SOCKS5，请检查 proxy.type）"
            : "";
        RuntimeLog::Error(std::string(tag) + ": 认证握手读取失败, wsa=" + std::to_string(err) + hint);
        WSASetLastError(err);
        return false;
    }

    if (choice[0] != socks5_proto::kVersion) {
        const char* httpHint = (choice[0] == 'H')
            ? "（对端返回 HTTP 响应，请将 proxy.type 设为 http 或改用混合端口）"
            : "";
        RuntimeLog::Error(std::string(tag) + ": 协议版本不匹配 ver=" + std::to_string(choice[0]) + httpHint);
        return false;
    }

    if (choice[1] == socks5_proto::kAuthNone) {
        return true;
    }
    if (choice[1] != socks5_proto::kAuthUserPass) {
        RuntimeLog::Error(std::string(tag) + ": 服务端拒绝支持的认证方式 method=" + std::to_string(choice[1]));
        return false;
    }
    if (!useCreds || endpoint.username.size() > 255 || endpoint.password.size() > 255) {
        RuntimeLog::Error(std::string(tag) + ": 服务端要求账密认证但凭据缺失或超长");
        return false;
    }

    std::vector<uint8_t> authPacket;
    authPacket.reserve(3 + endpoint.username.size() + endpoint.password.size());
    authPacket.push_back(0x01);
    authPacket.push_back(static_cast<uint8_t>(endpoint.username.size()));
    authPacket.insert(authPacket.end(), endpoint.username.begin(), endpoint.username.end());
    authPacket.push_back(static_cast<uint8_t>(endpoint.password.size()));
    authPacket.insert(authPacket.end(), endpoint.password.begin(), endpoint.password.end());

    if (!net::SendExact(sock, authPacket.data(), static_cast<int>(authPacket.size()), sendMs)) {
        RuntimeLog::Error(std::string(tag) + ": 账密帧发送失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }
    uint8_t reply[2] = {};
    if (!net::RecvExact(sock, reply, 2, recvMs) || reply[0] != 0x01 || reply[1] != 0x00) {
        RuntimeLog::Error(std::string(tag) + ": 账密认证未通过, status=" + std::to_string(reply[1]));
        return false;
    }
    return true;
}

inline void LogTunnelOpened(const char* label, SOCKET sock, const std::string& host, uint16_t port) {
    if (RuntimeLog::IsLevelEnabled(LogSeverity::Info)) {
        RuntimeLog::Info(std::string(label) + ": 隧道建立成功, sock=" +
            std::to_string(static_cast<unsigned long long>(sock)) + ", 目标=" + host + ":" + std::to_string(port));
    }
}

// A CONNECT reply and an ASSOCIATE reply have an identical address tail.
// Keep each read separate to preserve the TCP deadline and UDP per-read cap.
inline int AddressBytes(uint8_t type) {
    if (type == socks5_proto::kAddrIpv4) return 4;
    if (type == socks5_proto::kAddrIpv6) return 16;
    return -1;
}

struct BoundAddress {
    uint8_t bytes[255 + 2];
    int length = 0;

    bool Read(SOCKET sock, uint8_t type, int cap, const net::DeadlineTimer* timer = nullptr) {
        auto receive = [&](uint8_t* dst, int len) {
            const int ms = timer ? timer->RemainingMs(cap) : cap;
            return ms > 0 && net::RecvExact(sock, dst, len, ms);
        };
        length = AddressBytes(type);
        if (type == socks5_proto::kAddrDomain) {
            uint8_t size = 0;
            if (!receive(&size, 1)) return false;
            length = size;
        } else if (length < 0) {
            if (timer) RuntimeLog::Error("SOCKS5: 未知 BND.ATYP=" + std::to_string(type));
            return false;
        }
        if (receive(bytes, length + 2)) return true;
        if (timer) RuntimeLog::Error("SOCKS5: 读取绑定地址尾部失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }
};

inline bool OpenSocks5TcpTunnel(SOCKET sock, const std::string& targetHost, uint16_t targetPort, int budgetMs = -1) {
    std::vector<uint8_t> req;
    if (!EncodeSocks5Header(targetHost, targetPort, socks5_proto::kCmdConnect, 0, req)) {
        WSASetLastError(WSAEINVAL);
        return false;
    }
    const auto& cfg = RuntimeConfig::Instance();
    const int sendCap = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.sendMs);
    const int recvCap = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.recvMs);
    const int totalBudget = budgetMs > 0 ? budgetMs : cfg.timeouts.BudgetMs();
    const net::DeadlineTimer timer(totalBudget);

    const int authSendMs = timer.RemainingMs(sendCap);
    const int authRecvMs = timer.RemainingMs(recvCap);
    if (authSendMs <= 0 || authRecvMs <= 0) return false;
    if (!NegotiateSocks5Auth(sock, cfg.proxy, authSendMs, authRecvMs, "SOCKS5")) {
        return false;
    }

    const int sendReqMs = timer.RemainingMs(sendCap);
    if (sendReqMs <= 0 || !net::SendExact(sock, req.data(), static_cast<int>(req.size()), sendReqMs)) {
        RuntimeLog::Error("SOCKS5: 发送 CONNECT 失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }

    uint8_t hdr[4] = {};
    const int hdrMs = timer.RemainingMs(recvCap);
    if (hdrMs <= 0 || !net::RecvExact(sock, hdr, 4, hdrMs)) {
        RuntimeLog::Error("SOCKS5: 读取 CONNECT 响应头失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }
    if (hdr[0] != socks5_proto::kVersion || hdr[1] != socks5_proto::kReplyOk || hdr[2] != 0) {
        RuntimeLog::Error(
            "SOCKS5: 代理拒绝 CONNECT, rep=" + std::to_string(hdr[1]) +
            "(" + DescribeSocks5Reply(hdr[1]) + "), target=" + targetHost + ":" + std::to_string(targetPort) +
            ", bytes=" + net::FormatHexSnippet(hdr, 4, 8));
        return false;
    }

    BoundAddress bound;
    if (!bound.Read(sock, hdr[3], recvCap, &timer)) return false;
    LogTunnelOpened("SOCKS5", sock, targetHost, targetPort);
    return true;
}

inline int HttpStatusCode(std::string_view response) {
    const auto line = response.substr(0, response.find("\r\n"));
    if (line.size() < 12 || line.substr(0, 7) != "HTTP/1." ||
        (line[7] != '0' && line[7] != '1') || line[8] != ' ') return -1;
    const auto pos = line.find_first_not_of(' ', 8);
    if (pos == line.npos || line.size() - pos < 3) return -1;
    const auto end = pos + 3;
    if (end < line.size() && line[end] != ' ' && line[end] != '\t') return -1;
    uint32_t code = 0;
    return PolicyEngine::ParseUnsigned(line.substr(pos, 3), &code) && code >= 100 ? static_cast<int>(code) : -1;
}

inline bool OpenHttpConnectTunnel(SOCKET sock, const std::string& targetHost, uint16_t targetPort, int budgetMs = -1) {
    const auto& cfg = RuntimeConfig::Instance();
    const int sendCap = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.sendMs);
    const int recvCap = net::DeadlineTimer::ClampPositiveMs(cfg.timeouts.recvMs);
    const int totalBudget = budgetMs > 0 ? budgetMs : cfg.timeouts.BudgetMs();
    const net::DeadlineTimer timer(totalBudget);

    in6_addr v6{};
    const std::string authority = (inet_pton(AF_INET6, targetHost.c_str(), &v6) == 1)
        ? ("[" + targetHost + "]:" + std::to_string(targetPort))
        : (targetHost + ":" + std::to_string(targetPort));

    std::ostringstream req;
    req << "CONNECT " << authority << " HTTP/1.1\r\n"
        << "Host: " << authority << "\r\n";
    if (cfg.proxy.HasCredentials()) {
        req << "Proxy-Authorization: Basic " << EncodeBase64(cfg.proxy.username + ":" + cfg.proxy.password) << "\r\n";
    }
    req << "\r\n";
    const std::string payload = req.str();

    const int sendMs = timer.RemainingMs(sendCap);
    if (sendMs <= 0 || !net::SendExact(sock, payload.data(), static_cast<int>(payload.size()), sendMs)) {
        RuntimeLog::Error("HTTP CONNECT: 发送请求失败, wsa=" + std::to_string(WSAGetLastError()));
        return false;
    }

    std::string response;
    const int recvMs = timer.RemainingMs(recvCap);
    if (recvMs <= 0 || !net::RecvUntilDelimiter(sock, &response, "\r\n\r\n", recvMs, 2048)) {
        const int err = WSAGetLastError();
        const bool looksSocks = !response.empty() && static_cast<uint8_t>(response[0]) == socks5_proto::kVersion;
        const char* hint = looksSocks
            ? "（该端口返回了 SOCKS5 帧，请将 proxy.type 设为 socks5）"
            : ((err == WSAETIMEDOUT || err == WSAECONNRESET) ? "（请确认 proxy.type 与端口协议一致）" : "");
        RuntimeLog::Error("HTTP CONNECT: 读取响应失败, wsa=" + std::to_string(err) + hint);
        WSASetLastError(err);
        return false;
    }

    const int statusCode = HttpStatusCode(response);
    if (statusCode != 200) {
        const size_t eol = response.find("\r\n");
        const std::string statusLine = response.substr(0, eol == std::string::npos ? response.size() : eol);
        RuntimeLog::Error(
            "HTTP CONNECT: 隧道拒绝 status=" + std::to_string(statusCode) +
            ", line=\"" + statusLine + "\", hex=" +
            net::FormatHexSnippet(reinterpret_cast<const uint8_t*>(response.data()), response.size(), 32));
        return false;
    }

    LogTunnelOpened("HTTP CONNECT", sock, targetHost, targetPort);
    return true;
}

} // namespace codex_proxy::tunnel
