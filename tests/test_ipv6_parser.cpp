#ifdef NDEBUG
#undef NDEBUG
#endif
#include <array>
#include <cassert>
#include <string>

#include "core/PolicyEngine.hpp"

using codex_proxy::Ipv6Prefix;
using codex_proxy::PolicyEngine;

static bool MatchV6(const std::string& ip, const std::string& cidr) {
    Ipv6Prefix prefix{};
    std::array<uint8_t, 16> raw{};
    return PolicyEngine::ParseCidrV6(cidr, &prefix) &&
           PolicyEngine::ParseIpv6Address(ip, &raw) &&
           PolicyEngine::MatchesPrefixV6(raw, prefix);
}

int main() {
    std::array<uint8_t, 16> out{};

    assert(PolicyEngine::ParseIpv6Address("::", &out));
    for (auto b : out) assert(b == 0);
    assert(PolicyEngine::ParseIpv6Address("::1", &out));
    assert(out[15] == 1);
    assert(PolicyEngine::ParseIpv6Address("2001:db8::1", &out));
    assert(PolicyEngine::ParseIpv6Address("fc00::", &out));
    assert(PolicyEngine::ParseIpv6Address("FC00::", &out));

    assert(MatchV6("fc00::1", "fc00::/7"));
    assert(MatchV6("fd00::1", "fc00::/7"));
    assert(!MatchV6("fe00::1", "fc00::/7"));
    assert(MatchV6("fe80::1", "fe80::/10"));
    assert(!MatchV6("fec0::1", "fe80::/10"));
    assert(MatchV6("::1", "::1/128"));
    assert(!MatchV6("::2", "::1/128"));
    assert(MatchV6("2001:db8::1", "2001:db8::1/128"));
    assert(MatchV6("1234:5678:9abc:def0:1111:2222:3333:4444", "::/0"));
    assert(PolicyEngine::ParseIpv6Address("::ffff:192.0.2.128", &out));

    assert(!PolicyEngine::ParseIpv6Address("2001:::1", &out));
    assert(!PolicyEngine::ParseIpv6Address("gggg::1", &out));

    PolicyEngine engine;
    engine.Compile();
    auto v1 = engine.Evaluate("", "192.168.1.5", false, 3478, "udp");
    assert(v1.matchedRule && v1.action == "direct");
    auto v2 = engine.Evaluate("", "fe80::1", true, 50000, "udp");
    assert(v2.matchedRule && v2.action == "direct");
    auto v3 = engine.Evaluate("", "10.0.0.8", false, 443, "tcp");
    assert(v3.matchedRule && v3.action == "direct");
    auto v4 = engine.Evaluate("", "74.125.247.128", false, 3478, "udp");
    assert(!v4.matchedRule);

    return 0;
}
