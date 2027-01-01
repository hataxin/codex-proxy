#include "Loopback.hpp"
#include "Property.hpp"
#include "intercept/InterceptState.hpp"

// Capture calls at the socket boundary. No hook is installed and no external connection is made.
namespace codex_proxy::intercept {
void StartExitIpProbeOnce() { CHECK(false); }
}

using namespace codex_proxy;
using namespace codex_proxy::intercept;
using namespace property;

namespace {
sockaddr_storage received{};
int calls = 0;
DWORD sent = 0;
char initial[] = "test";

int WSAAPI Capture(SOCKET, const sockaddr* addr, int len) {
    CHECK(addr && len == (addr->sa_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)));
    std::memcpy(&received, addr, len);
    ++calls;
    WSASetLastError(WSAENETUNREACH);
    return SOCKET_ERROR;
}

int WSAAPI CaptureWsa(SOCKET s, const sockaddr* addr, int len, LPWSABUF, LPWSABUF, LPQOS, LPQOS) {
    return Capture(s, addr, len);
}

BOOL PASCAL CaptureEx(SOCKET s, const sockaddr* addr, int len, PVOID buf, DWORD size, LPDWORD, LPOVERLAPPED) {
    Capture(s, addr, len);
    CHECK((buf == initial && size == 4) || (!buf && !size));
    sent = size;
    WSASetLastError(WSA_IO_PENDING);
    return FALSE;
}

void CheckRoutes() {
    loopback::Socket tcp, udp(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    auto& cfg = RuntimeConfig::Instance();
    cfg.fakeIp.enabled = false;
    cfg.policy.routing.bypassPrivateNetworks = false;
    cfg.policy.allowedPorts = {53, 443};
    cfg.policy.Compile();
    for (trial = 0; trial < 240; ++trial) {
        bool datagram = Pick(2), loop = Pick(5) == 0;
        SOCKET sock = datagram ? udp.fd : tcp.fd;
        cfg.proxy.port = Pick(5) ? 1024 + Pick(64000) : 0;
        cfg.policy.udpMode = Pick(2) ? "block" : "direct";
        cfg.policy.dnsMode = Pick(2) ? "proxy" : "direct";
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(loop ? INADDR_LOOPBACK : 0xcb007101u + Pick(250));
        const uint16_t port = Pick(2) ? 443 : Pick(2) ? 53 : 5000;
        dst.sin_port = htons(port);
        auto* addr = reinterpret_cast<const sockaddr*>(&dst);
        const bool active = cfg.proxy.port && !loop;
        const bool block = active && datagram && cfg.policy.udpMode == "block" && port != 53;
        const bool proxy = active && !datagram && (port == 443 || (port == 53 && cfg.policy.dnsMode == "proxy"));
        for (int api = 0; api < 3; ++api) {
            calls = 0;
            OVERLAPPED ov{};
            DWORD transferred = 0;
            if (api == 0) CHECK(DetourConnect(sock, addr, sizeof(dst)) == SOCKET_ERROR);
            if (api == 1) CHECK(DetourWsaConnect(sock, addr, sizeof(dst), nullptr, nullptr, nullptr, nullptr) == SOCKET_ERROR);
            if (api == 2) CHECK(!DetourConnectEx(sock, addr, sizeof(dst), initial, 4, &transferred, &ov));
            const int err = WSAGetLastError();
            const int expected = block ? WSAEACCES : api == 2 ? WSA_IO_PENDING : WSAENETUNREACH;
            if (err != expected) std::fprintf(stderr, "api=%d udp=%d block=%d proxy=%d port=%d err=%d expected=%d calls=%d\n",
                api, datagram, block, proxy, port, err, expected, calls);
            CHECK(err == expected);
            CHECK(calls == (block ? 0 : 1));
            if (block) continue;
            auto& to = reinterpret_cast<const sockaddr_in&>(received);
            CHECK(to.sin_addr.s_addr == (proxy ? htonl(INADDR_LOOPBACK) : dst.sin_addr.s_addr));
            CHECK(ntohs(to.sin_port) == (proxy ? cfg.proxy.port : port));
            if (api == 2) {
                PendingConnectEx pending{};
                CHECK(sent == (proxy ? 0 : 4));
                CHECK(TakeConnectExPending(&ov, &pending) == proxy);
                if (proxy) CHECK(pending.sock == sock && pending.port == port && pending.initialBuf == initial &&
                                 pending.initialLen == 4 && pending.bytesSentPtr == &transferred && !pending.isUdp);
                CHECK(!TakeConnectExPending(&ov, nullptr));
            }
        }
    }
    CHECK(State().connectExPending.empty());
}

void CheckFamilies() {
    loopback::Socket sock(socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP));
    auto& cfg = RuntimeConfig::Instance();
    cfg.proxy.port = 7890;
    sockaddr_in6 dst{};
    dst.sin6_family = AF_INET6;
    dst.sin6_port = htons(443);
    CHECK(inet_pton(AF_INET6, "2001:db8::b", &dst.sin6_addr) == 1);
    const auto* sa = reinterpret_cast<const sockaddr*>(&dst);
    for (int len = -1; len < int(sizeof(dst)); ++len) {
        CHECK(DetourConnect(sock, sa, len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    }
    for (auto mode : {"direct", "proxy", "block"}) {
        cfg.policy.ipv6Mode = mode;
        calls = 0;
        CHECK(DetourConnect(sock, sa, sizeof(dst)) == SOCKET_ERROR);
        if (cfg.policy.ipv6Mode == "block") {
            CHECK(WSAGetLastError() == WSAEAFNOSUPPORT && !calls);
        } else {
            CHECK(calls == 1 && received.ss_family == AF_INET6);
            auto& to = reinterpret_cast<const sockaddr_in6&>(received);
            if (cfg.policy.ipv6Mode == "direct") CHECK(std::memcmp(&dst, &to, sizeof(dst)) == 0);
            else CHECK(IN6_IS_ADDR_V4MAPPED(&to.sin6_addr) && net::IsIpv6Loopback(to.sin6_addr) &&
                       ntohs(to.sin6_port) == cfg.proxy.port);
        }
    }
}
}

int main() {
    loopback::Winsock sockets;
    RuntimeLog::SetLevel(LogSeverity::Error);
    auto& orig = State().orig;
    orig.connect = Capture;
    orig.wsaConnect = CaptureWsa;
    orig.connectExFallback = CaptureEx;
    CheckRoutes();
    CheckFamilies();
}
