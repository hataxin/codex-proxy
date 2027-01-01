#ifdef NDEBUG
#undef NDEBUG
#endif
#include <cassert>
#include <string>

#include "core/RuntimeConfig.hpp"
#include "transport/UpstreamTunnel.hpp"

int main() {
    using codex_proxy::UpstreamEndpoint;
    using codex_proxy::tunnel::EncodeBase64;
    namespace s5 = codex_proxy::tunnel::socks5_proto;

    assert(EncodeBase64("") == "");
    assert(EncodeBase64("f") == "Zg==");
    assert(EncodeBase64("fo") == "Zm8=");
    assert(EncodeBase64("foo") == "Zm9v");
    assert(EncodeBase64("foob") == "Zm9vYg==");
    assert(EncodeBase64("fooba") == "Zm9vYmE=");
    assert(EncodeBase64("foobar") == "Zm9vYmFy");
    assert(EncodeBase64("admin:secret123") == "YWRtaW46c2VjcmV0MTIz");
    assert(EncodeBase64("user:pass") == "dXNlcjpwYXNz");
    assert(EncodeBase64("user:p@$$w0rd#!") == "dXNlcjpwQCQkdzByZCMh");

    assert(s5::kVersion == 0x05);
    assert(s5::kAuthNone == 0x00);
    assert(s5::kAuthUserPass == 0x02);

    UpstreamEndpoint ep;
    assert(ep.host == "127.0.0.1");
    assert(ep.port == 7890);
    assert(ep.protocol == "socks5");
    assert(!ep.HasCredentials());

    return 0;
}
