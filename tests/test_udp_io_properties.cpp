#include "Loopback.hpp"
#include "Property.hpp"
#include "intercept/InterceptState.hpp"

// Exercise the existing network adapters as plain functions. No DLL loading,
// hook installation, IP probe, proxy, or non-loopback peer is involved.
namespace codex_proxy::intercept {
void StartExitIpProbeOnce() { CHECK(false); }
}

using namespace codex_proxy;
using namespace codex_proxy::intercept;
using namespace property;

namespace {
sockaddr_in BindLocal(SOCKET s) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto* sa = reinterpret_cast<sockaddr*>(&addr);
    int len = sizeof(addr);
    CHECK(bind(s, sa, len) == 0 && getsockname(s, sa, &len) == 0);
    DWORD limit = 3000;
    CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&limit), sizeof(limit)) == 0);
    return addr;
}

int WSAAPI NoSendTo(SOCKET, const char*, int, int, const sockaddr*, int) { CHECK(false); }
int WSAAPI NoWsaSendTo(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int,
                       LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) { CHECK(false); }

void AttachTestPeer(SOCKET client, const sockaddr_in& peer) {
    auto& orig = State().orig;
    orig.recv = recv;
    orig.recvFrom = recvfrom;
    orig.wsaRecv = WSARecv;
    orig.wsaRecvFrom = WSARecvFrom;
    orig.send = send;
    orig.wsaSend = WSASend;
    orig.sendTo = NoSendTo;
    orig.wsaSendTo = NoWsaSendTo;
    auto& relay = State().udpRelays[client];
    relay.relayConnected = true;
    relay.relayAddrLen = sizeof(peer);
    std::memcpy(&relay.relayAddr, &peer, sizeof(peer));
    SetUdpDefaultTarget(client, "203.0.113.7", 443);
}

void PendingReceive(SOCKET client, SOCKET server, const std::vector<char>& frame, const std::string& data) {
    std::string out(data.size(), '\0');
    WSABUF buf{ULONG(out.size()), out.data()};
    WSAOVERLAPPED ovl{};
    ovl.hEvent = WSACreateEvent();
    CHECK(ovl.hEvent != WSA_INVALID_EVENT);
    DWORD flags = 0, transferred = 0;
    CHECK(DetourWsaRecv(client, &buf, 1, nullptr, &flags, &ovl, nullptr) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == WSA_IO_PENDING);
    buf = {}; // Caller may reuse the descriptor, but not its backing storage.
    CHECK(send(server, frame.data(), int(frame.size()), 0) == int(frame.size()));
    CHECK(WSAWaitForMultipleEvents(1, &ovl.hEvent, TRUE, 3000, FALSE) == WSA_WAIT_EVENT_0);
    CHECK(WSAGetOverlappedResult(client, &ovl, &transferred, FALSE, &flags));
    CHECK(CompleteUdpOverlapped(&ovl, transferred, &transferred));
    CHECK(out == data && transferred == data.size());
    CHECK(!CompleteUdpOverlapped(&ovl, transferred, &transferred));
    CHECK(WSACloseEvent(ovl.hEvent));
}

DWORD callbacks, completed;
void CALLBACK Received(DWORD error, DWORD bytes, LPWSAOVERLAPPED, DWORD) {
    CHECK(!error);
    ++callbacks;
    completed = bytes;
}

void CallbackReceive(SOCKET client, SOCKET server, const std::vector<char>& frame, const std::string& data) {
    std::string out(data.size(), '\0');
    WSABUF buf{ULONG(out.size()), out.data()};
    WSAOVERLAPPED ovl{};
    DWORD flags = 0;
    callbacks = completed = 0;
    CHECK(send(server, frame.data(), int(frame.size()), 0) == int(frame.size()));
    CHECK(net::PollSocketReady(client, false, 3000));
    const int rc = DetourWsaRecvFrom(client, &buf, 1, nullptr, &flags, nullptr, nullptr, &ovl, Received);
    CHECK(rc == 0 || WSAGetLastError() == WSA_IO_PENDING);
    CHECK(callbacks == 0);
    const auto start = GetTickCount64();
    while (!callbacks && GetTickCount64() - start < 3000) SleepEx(20, TRUE);
    CHECK(callbacks == 1 && completed == data.size() && out == data);
}
} // namespace

int main() {
    loopback::Winsock startup;
    RuntimeLog::SetLevel(LogSeverity::Error);
    RuntimeConfig::Instance().policy.Compile();
    loopback::Socket client(socket(AF_INET, SOCK_DGRAM, 0)), peer(socket(AF_INET, SOCK_DGRAM, 0));
    auto a = BindLocal(client), b = BindLocal(peer);
    CHECK(connect(client, reinterpret_cast<sockaddr*>(&b), sizeof(b)) == 0);
    CHECK(connect(peer, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    AttachTestPeer(client, b);
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(443);
    CHECK(inet_pton(AF_INET, "203.0.113.7", &dst.sin_addr) == 1);
    const auto* to = reinterpret_cast<const sockaddr*>(&dst);
    for (trial = 0; trial < 160; ++trial) {
        const int n = 1 + Pick(1400), split = Pick(n+1);
        std::string data(n, 'x'), out(n, '\0');
        for (auto& c : data) c = char(rng());
        WSABUF bufs[] = {{ULONG(split), data.data()}, {ULONG(n-split), data.data()+split}};
        DWORD count = 0, flags = 0;
        switch (trial % 4) {
        case 0: CHECK(DetourSend(client, data.data(), n, 0) == n); break;
        case 1: CHECK(DetourSendTo(client, data.data(), n, 0, to, sizeof(dst)) == n); break;
        case 2: CHECK(DetourWsaSend(client, bufs, 2, &count, 0, nullptr, nullptr) == 0 && count == n); break;
        case 3: CHECK(DetourWsaSendTo(client, bufs, 2, &count, 0, to, sizeof(dst), nullptr, nullptr) == 0 && count == n); break;
        }
        std::vector<char> frame(n+10);
        CHECK(recv(peer, frame.data(), int(frame.size()), 0) == int(frame.size()));
        CHECK(std::equal(data.begin(), data.end(), frame.begin()+10));
        if (trial % 10 == 0) PendingReceive(client, peer, frame, data);
        if (trial % 10 == 1) CallbackReceive(client, peer, frame, data);
        CHECK(send(peer, frame.data(), int(frame.size()), 0) == int(frame.size()));
        sockaddr_in source{};
        auto* from = reinterpret_cast<sockaddr*>(&source);
        int len = sizeof(source);
        bufs[0].buf = out.data();
        bufs[1].buf = out.data() + split;
        const int mode = (trial / 4) % 4;
        switch (mode) {
        case 0: CHECK(DetourRecv(client, out.data(), n, 0) == n); break;
        case 1: CHECK(DetourRecvFrom(client, out.data(), n, 0, from, &len) == n); break;
        case 2: CHECK(DetourWsaRecv(client, bufs, 2, &count, &flags, nullptr, nullptr) == 0 && count == n); break;
        case 3: CHECK(DetourWsaRecvFrom(client, bufs, 2, &count, &flags, from, &len, nullptr, nullptr) == 0 && count == n); break;
        }
        CHECK(out == data);
        if (mode % 2) CHECK(len == sizeof(dst) && source.sin_port == dst.sin_port &&
                            source.sin_addr.s_addr == dst.sin_addr.s_addr);
        CHECK(send(peer, frame.data(), int(frame.size()), 0) == int(frame.size()));
        CHECK(DetourRecv(client, out.data(), n-1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEMSGSIZE);
    }
    for (int len = -1; len < int(sizeof(dst)); ++len) {
        CHECK(DetourSendTo(client, "x", 1, 0, to, len) == SOCKET_ERROR);
        CHECK(WSAGetLastError() == WSAEFAULT);
    }
    CleanupUdpSocketState(client);
    CHECK(State().udpRelays.empty() && State().udpAsyncRecvs.empty() && State().udpAsyncSends.empty());
}
