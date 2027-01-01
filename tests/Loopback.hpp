#pragma once
#include "transport/NetPrimitives.hpp"
#include <stdexcept>

namespace loopback {

inline void Check(bool ok, const char* op) {
    if (!ok) throw std::runtime_error(std::string(op) + ", WSA=" + std::to_string(WSAGetLastError()));
}

struct Winsock {
    Winsock() {
        WSADATA data{};
        Check(WSAStartup(MAKEWORD(2, 2), &data) == 0, "WSAStartup");
    }
    ~Winsock() { WSACleanup(); }
};

struct Socket {
    SOCKET fd;
    explicit Socket(SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) : fd(s) {
        Check(s != INVALID_SOCKET, "socket");
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { closesocket(fd); }
    operator SOCKET() const { return fd; }
};

struct Pair {
    Socket writer;
    Socket reader;

    Pair() : reader(Connect(writer)) {
        DWORD timeout = 3000;
        Check(setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
                         sizeof(timeout)) == 0, "SO_RCVTIMEO");
    }

    void Send(std::string_view data) {
        Check(codex_proxy::net::SendExact(writer, data.data(), static_cast<int>(data.size()), 3000), "send");
    }

private:
    static SOCKET Connect(SOCKET client) {
        Socket server;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* addr = reinterpret_cast<sockaddr*>(&a);
        int len = sizeof(a);
        Check(bind(server, addr, len) == 0, "bind");
        Check(getsockname(server, addr, &len) == 0, "getsockname");
        Check(listen(server, 1) == 0, "listen");
        Check(connect(client, addr, len) == 0, "connect");
        return accept(server, nullptr, nullptr);
    }
};

} // namespace loopback
