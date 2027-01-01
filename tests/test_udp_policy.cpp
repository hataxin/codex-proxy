#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>

#include "core/PolicyEngine.hpp"

int main() {
    using codex_proxy::ResolveUdpDisposition;
    using codex_proxy::UdpDisposition;

    assert(ResolveUdpDisposition("auto", "socks5", "block") == UdpDisposition::Proxy);
    assert(ResolveUdpDisposition("auto", "http", "block") == UdpDisposition::Block);
    assert(ResolveUdpDisposition("auto", "http", "direct") == UdpDisposition::Direct);
    assert(ResolveUdpDisposition("proxy", "http", "block") == UdpDisposition::Proxy);
    assert(ResolveUdpDisposition("direct", "socks5", "block") == UdpDisposition::Direct);
    assert(ResolveUdpDisposition("block", "socks5", "direct") == UdpDisposition::Block);
    assert(ResolveUdpDisposition("invalid", "socks5", "direct") == UdpDisposition::Block);
    return 0;
}
