#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

#include "transport/NetPrimitives.hpp"

int main() {
    WSADATA data{};
    assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);

    SOCKET s6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    assert(s6 != INVALID_SOCKET);

    int err = 0;
    const auto status = codex_proxy::net::EnableDualStackIfV6(s6, AF_INET6, &err);
    assert(status == codex_proxy::net::DualStackStatus::Configured ||
           status == codex_proxy::net::DualStackStatus::AlreadyDualStack);
    assert(err == 0);

    DWORD v6Only = 1;
    int optLen = sizeof(v6Only);
    assert(getsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<char*>(&v6Only), &optLen) == 0);
    assert(v6Only == 0);

    sockaddr_in6 mapped{};
    mapped.sin6_family = AF_INET6;
    mapped.sin6_addr.u.Byte[10] = 0xFF;
    mapped.sin6_addr.u.Byte[11] = 0xFF;
    mapped.sin6_addr.u.Byte[12] = 127;
    mapped.sin6_addr.u.Byte[15] = 1;
    assert(codex_proxy::net::IsV4MappedV6(mapped));

    sockaddr_in6 native{};
    native.sin6_family = AF_INET6;
    native.sin6_addr = in6addr_loopback;
    assert(!codex_proxy::net::IsV4MappedV6(native));

    closesocket(s6);
    WSACleanup();
    return 0;
}
