#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "../core/RuntimeConfig.hpp"
#include "../core/RuntimeLog.hpp"

namespace codex_proxy::net {

using SteadyClock = std::chrono::steady_clock;

class DeadlineTimer {
public:
    explicit DeadlineTimer(int budgetMs)
        : deadline_(SteadyClock::now() + std::chrono::milliseconds(ClampPositiveMs(budgetMs))) {}

    static int ClampPositiveMs(int ms) {
        return ms > 0 ? ms : 5000;
    }

    int RemainingMs(int capMs = -1) const {
        const auto now = SteadyClock::now();
        if (now >= deadline_) {
            WSASetLastError(WSAETIMEDOUT);
            return 0;
        }
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - now).count();
        if (left <= 0) {
            WSASetLastError(WSAETIMEDOUT);
            return 0;
        }
        const int clamped = left > (std::numeric_limits<int>::max)()
            ? (std::numeric_limits<int>::max)()
            : static_cast<int>(left);
        if (capMs > 0) {
            return clamped < capMs ? clamped : capMs;
        }
        return clamped;
    }

private:
    SteadyClock::time_point deadline_;
};

inline std::string FormatHexSnippet(const uint8_t* bytes, size_t len, size_t maxCount = 32) {
    if (!bytes || len == 0 || maxCount == 0) return {};
    const size_t limit = len < maxCount ? len : maxCount;
    std::string out;
    out.reserve(limit * 3 + 4);
    constexpr char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < limit; ++i) {
        if (i > 0) out.push_back(' ');
        out.push_back(digits[bytes[i] >> 4]);
        out.push_back(digits[bytes[i] & 15]);
    }
    if (len > limit) out.append(" ...");
    return out;
}

inline bool PollSocketReady(SOCKET sock, bool checkWrite, int timeoutMs) {
    if (sock == INVALID_SOCKET) {
        WSASetLastError(WSAEINVAL);
        return false;
    }
    const int waitMs = DeadlineTimer::ClampPositiveMs(timeoutMs);
    fd_set set;
    FD_ZERO(&set);
    FD_SET(sock, &set);
    timeval tv{};
    tv.tv_sec = waitMs / 1000;
    tv.tv_usec = (waitMs % 1000) * 1000;
    const int rc = select(0, checkWrite ? nullptr : &set, checkWrite ? &set : nullptr, nullptr, &tv);
    if (rc > 0) return true;
    if (rc == 0) WSASetLastError(WSAETIMEDOUT);
    return false;
}

inline bool WaitConnectFinished(SOCKET sock, int timeoutMs) {
    if (!PollSocketReady(sock, true, timeoutMs)) return false;
    int soErr = 0;
    int optLen = sizeof(soErr);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &optLen) != 0) {
        return false;
    }
    if (soErr != 0) {
        WSASetLastError(soErr);
        return false;
    }
    return true;
}

template<class Operation>
inline int RetryIo(SOCKET sock, bool writing, const DeadlineTimer& timer, Operation op) {
    for (;;) {
        const int n = op();
        if (n > 0) return n;
        if (n == 0) {
            WSASetLastError(WSAECONNRESET);
            return SOCKET_ERROR;
        }
        const int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) return SOCKET_ERROR;
        const int left = timer.RemainingMs();
        if (!left || !PollSocketReady(sock, writing, left)) return SOCKET_ERROR;
    }
}

template<class Operation>
inline bool TransferExact(SOCKET sock, bool writing, int length, int timeoutMs, Operation op) {
    const DeadlineTimer timer(timeoutMs);
    for (int pos = 0; pos < length;) {
        const int n = RetryIo(sock, writing, timer, [&] { return op(pos, length - pos); });
        if (n <= 0) return false;
        pos += n;
    }
    return true;
}

inline bool SendExact(SOCKET sock, const void* buffer, int totalBytes, int timeoutMs) {
    if (totalBytes < 0 || (!buffer && totalBytes)) { WSASetLastError(WSAEINVAL); return false; }
    return TransferExact(sock, true, totalBytes, timeoutMs, [&](int pos, int len) {
        return send(sock, static_cast<const char*>(buffer) + pos, len, 0);
    });
}

inline bool RecvExact(SOCKET sock, uint8_t* buffer, int totalBytes, int timeoutMs) {
    if (totalBytes < 0 || (!buffer && totalBytes)) { WSASetLastError(WSAEINVAL); return false; }
    return TransferExact(sock, false, totalBytes, timeoutMs, [&](int pos, int len) {
        return recv(sock, reinterpret_cast<char*>(buffer) + pos, len, 0);
    });
}

// The handshake owns the stream until the first delimiter. Peek so that data
// already sent through the tunnel stays in Winsock's receive queue.
inline bool RecvUntilDelimiter(SOCKET sock, std::string* out, std::string_view marker, int timeoutMs, int maxBytes) {
    if (!out || marker.empty()) { WSASetLastError(WSAEINVAL); return false; }
    const int cap = maxBytes > 0 ? maxBytes : 1024;
    const DeadlineTimer timer(timeoutMs);
    out->resize(cap);
    int done = 0;
    while (done < cap) {
        const int left = timer.RemainingMs();
        if (!left || !PollSocketReady(sock, false, left)) break;
        char* tail = out->data() + done;
        const int peeked = RetryIo(sock, false, timer, [&] { return recv(sock, tail, cap - done, MSG_PEEK); });
        if (peeked <= 0) break;
        const std::string_view visible(out->data(), done + peeked);
        const size_t start = size_t(done) >= marker.size() ? done - marker.size() + 1 : 0;
        const auto pos = visible.find(marker, start);
        const int take = pos == visible.npos ? peeked : static_cast<int>(pos + marker.size()) - done;
        const int n = RetryIo(sock, false, timer, [&] { return recv(sock, tail, take, 0); });
        if (n <= 0) break;
        done += n;
        if (n == take && pos != visible.npos) {
            out->resize(done);
            return true;
        }
    }
    out->resize(done);
    if (done == cap) WSASetLastError(WSAEMSGSIZE);
    return false;
}

enum class DualStackStatus {
    NotApplicable,
    AlreadyDualStack,
    Configured,
    Failed,
};

inline bool IsV4MappedV6(const sockaddr_in6& addr) {
    return IN6_IS_ADDR_V4MAPPED(&addr.sin6_addr) != 0;
}

inline DualStackStatus EnableDualStackIfV6(SOCKET sock, int family, int* errOut = nullptr) {
    if (errOut) *errOut = 0;
    if (sock == INVALID_SOCKET || family != AF_INET6) {
        return DualStackStatus::NotApplicable;
    }
    DWORD v6Only = 1;
    int len = sizeof(v6Only);
    if (getsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&v6Only), &len) == 0 && v6Only == 0) {
        return DualStackStatus::AlreadyDualStack;
    }
    v6Only = 0;
    if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6Only), sizeof(v6Only)) == 0) {
        return DualStackStatus::Configured;
    }
    if (errOut) *errOut = WSAGetLastError();
    return DualStackStatus::Failed;
}

inline bool IsIpv4Loopback(const in_addr& addr) {
    return (ntohl(addr.s_addr) >> 24) == 127u;
}

inline bool IsIpv6Loopback(const in6_addr& addr) {
    if (IN6_IS_ADDR_LOOPBACK(&addr)) return true;
    if (!IN6_IS_ADDR_V4MAPPED(&addr)) return false;
    in_addr v4{};
    std::memcpy(&v4, reinterpret_cast<const uint8_t*>(&addr) + 12, sizeof(v4));
    return IsIpv4Loopback(v4);
}

inline bool IsLoopbackHostname(std::string_view raw) {
    raw = PolicyEngine::Trim(raw);
    if (raw.size() >= 2 && raw.front() == '[' && raw.back() == ']') {
        raw.remove_prefix(1);
        raw.remove_suffix(1);
    }
    while (!raw.empty() && raw.back() == '.') raw.remove_suffix(1);
    if (raw.empty() || raw.size() >= INET6_ADDRSTRLEN) return false;
    if (raw.front() == 'l' || raw.front() == 'L')
        return raw.size() == 9 && PolicyEngine::Lowercase(raw) == "localhost";
    if (raw.front() != '0' && raw.front() != '1' && raw.front() != ':') return false;
    if (raw.find('\0') != raw.npos) return false;
    char host[INET6_ADDRSTRLEN];
    std::memcpy(host, raw.data(), raw.size());
    host[raw.size()] = '\0';
    if (raw.find(':') == raw.npos) {
        in_addr v4{};
        return inet_pton(AF_INET, host, &v4) == 1 && IsIpv4Loopback(v4);
    }
    in6_addr v6{};
    return inet_pton(AF_INET6, host, &v6) == 1 && IsIpv6Loopback(v6);
}

inline bool IsLoopbackEndpoint(const sockaddr* sa, int saLen) {
    if (!sa || saLen < static_cast<int>(sizeof(sa->sa_family))) return false;
    if (sa->sa_family == AF_INET) {
        if (saLen < static_cast<int>(sizeof(sockaddr_in))) return false;
        return IsIpv4Loopback(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr);
    }
    if (sa->sa_family == AF_INET6) {
        if (saLen < static_cast<int>(sizeof(sockaddr_in6))) return false;
        return IsIpv6Loopback(reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr);
    }
    return false;
}

// Per-process cooldown gate preventing repeated TCP control handshakes when upstream lacks SOCKS5 UDP.
class UdpBackoffGate {
public:
    explicit UdpBackoffGate(uint64_t cooldownMs = 60000) : cooldownMs_(cooldownMs) {}

    bool IsCoolingDown(uint64_t nowMs) const {
        std::lock_guard<std::mutex> lock(mu_);
        return CoolingDown(nowMs);
    }

    bool NoteFailure(uint64_t nowMs) {
        std::lock_guard<std::mutex> lock(mu_);
        const bool enteredNewWindow = !CoolingDown(nowMs);
        lastFailure_ = nowMs;
        return enteredNewWindow;
    }

    void NoteSuccess() {
        std::lock_guard<std::mutex> lock(mu_);
        lastFailure_.reset();
    }

private:
    uint64_t cooldownMs_;
    mutable std::mutex mu_;
    std::optional<uint64_t> lastFailure_;

    // Unsigned elapsed time is well-defined across one tick counter wrap.
    bool CoolingDown(uint64_t nowMs) const {
        return lastFailure_ && nowMs - *lastFailure_ < cooldownMs_;
    }
};

class PacketTrace {
public:
    static void Record(const char* direction, SOCKET sock, const char* data, int byteCount) {
        if (!RuntimeConfig::Instance().trafficLogging) return;
        std::string preview;
        if (data && byteCount > 0) {
            const int take = byteCount < 64 ? byteCount : 64;
            preview.reserve(static_cast<size_t>(take));
            for (int i = 0; i < take; ++i) {
                const unsigned char ch = static_cast<unsigned char>(data[i]);
                preview.push_back((ch >= 32 && ch <= 126) ? static_cast<char>(ch) : '.');
            }
            if (byteCount > take) preview.append("...");
        }
        RuntimeLog::Info(
            std::string("[TRAFFIC][") + direction + "] sock=" +
            std::to_string(static_cast<unsigned long long>(sock)) +
            " bytes=" + std::to_string(byteCount) +
            " data=\"" + preview + "\"");
    }
};

} // namespace codex_proxy::net
