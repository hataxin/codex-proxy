#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

#include "transport/NetPrimitives.hpp"

int main() {
    WSADATA data{};
    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);

    using codex_proxy::net::IsLoopbackEndpoint;
    using codex_proxy::net::IsLoopbackHostname;

    assert(IsLoopbackHostname("localhost"));
    assert(IsLoopbackHostname("LOCALHOST."));
    assert(IsLoopbackHostname("127.0.0.1"));
    assert(IsLoopbackHostname("127.255.255.254"));
    assert(IsLoopbackHostname("::1"));
    assert(IsLoopbackHostname("[::1]"));
    assert(IsLoopbackHostname("::ffff:127.0.0.2"));
    assert(!IsLoopbackHostname("127.example.com"));
    assert(!IsLoopbackHostname("192.168.1.1"));
    assert(!IsLoopbackHostname("8.8.8.8"));

    sockaddr_in a4{};
    a4.sin_family = AF_INET;
    assert(inet_pton(AF_INET, "127.0.0.2", &a4.sin_addr) == 1);
    assert(IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a4), sizeof(a4)));
    assert(!IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a4), sizeof(a4.sin_family)));

    assert(inet_pton(AF_INET, "126.255.255.255", &a4.sin_addr) == 1);
    assert(!IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a4), sizeof(a4)));

    sockaddr_in6 a6{};
    a6.sin6_family = AF_INET6;
    assert(inet_pton(AF_INET6, "::1", &a6.sin6_addr) == 1);
    assert(IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a6), sizeof(a6)));

    assert(inet_pton(AF_INET6, "::ffff:127.0.0.8", &a6.sin6_addr) == 1);
    assert(IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a6), sizeof(a6)));

    assert(inet_pton(AF_INET6, "::ffff:8.8.8.8", &a6.sin6_addr) == 1);
    assert(!IsLoopbackEndpoint(reinterpret_cast<const sockaddr*>(&a6), sizeof(a6)));

    sockaddr unsup{};
    unsup.sa_family = AF_UNSPEC;
    assert(!IsLoopbackEndpoint(&unsup, sizeof(unsup)));
    assert(!IsLoopbackEndpoint(nullptr, 0));

    assert(WSACleanup() == 0);
    return 0;
}
