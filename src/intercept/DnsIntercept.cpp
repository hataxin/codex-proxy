#include "InterceptState.hpp"

#include <charconv>

namespace codex_proxy::intercept {

namespace {

uint16_t ParseServicePort(std::string_view svc, const char* proto) {
    svc = PolicyEngine::Trim(svc);
    if (svc.empty()) return 0;
    uint32_t port = 0;
    if (PolicyEngine::ParseUnsigned(svc, &port, 10)) {
        return (port > 0 && port <= 65535) ? static_cast<uint16_t>(port) : 0;
    }
    const std::string name(svc);
    servent* ent = getservbyname(name.c_str(), (proto && *proto) ? proto : "tcp");
    if (!ent) return 0;
    const int p = ntohs(static_cast<u_short>(ent->s_port));
    return (p > 0 && p <= 65535) ? static_cast<uint16_t>(p) : 0;
}

// Unified FakeIP synthesis decision for getaddrinfo / GetAddrInfoW / gethostbyname.
bool TrySynthesizeVirtualNode(const std::string& host, uint16_t port, int familyHint, std::string* fakeNodeOut) {
    const auto& cfg = RuntimeConfig::Instance();
    if (!ShouldUseVirtualIp(cfg) || host.empty()) return false;
    if (net::IsLoopbackHostname(host) || IsIpLiteral(host)) return false;

    const RouteVerdict verdict = cfg.policy.Evaluate(host, "", false, port, "tcp");
    if (verdict.action == "direct") {
        if (RuntimeLog::IsLevelEnabled(LogSeverity::Debug)) {
            RuntimeLog::Debug("[DNS] 命中直连规则跳过 FakeIP: " + host);
        }
        return false;
    }

    if (familyHint != AF_UNSPEC && familyHint != AF_INET && familyHint != AF_INET6) {
        return false;
    }

    const uint32_t assigned = VirtualIpPool::Instance().AllocateForDomain(host);
    if (assigned == 0) return false;

    const std::string ip4 = VirtualIpPool::FormatIpv4(assigned);
    if (ip4.empty()) return false;
    *fakeNodeOut = (familyHint == AF_INET6) ? ("::ffff:" + ip4) : ip4;
    return true;
}

} // namespace

int WSAAPI DetourGetAddrInfoA(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* result) {
    auto orig = State().orig.getAddrInfoA;
    if (!orig) return EAI_FAIL;

    if (node && *node) {
        const uint16_t port = service ? ParseServicePort(service, "tcp") : 0;
        const int fam = hints ? hints->ai_family : AF_UNSPEC;
        std::string fakeNode;
        if (TrySynthesizeVirtualNode(node, port, fam, &fakeNode)) {
            const int rc = orig(fakeNode.c_str(), service, hints, result);
            if (rc == 0) return 0;
            RuntimeLog::Warn("DNS(A): FakeIP 回填失败 rc=" + std::to_string(rc) + "，回退原始解析 " + std::string(node));
        }
    }
    return orig(node, service, hints, result);
}

int WSAAPI DetourGetAddrInfoW(PCWSTR node, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* result) {
    auto orig = State().orig.getAddrInfoW;
    if (!orig) return EAI_FAIL;

    if (node && *node) {
        const std::string hostUtf8 = WideToUtf8(node);
        const std::string svcUtf8 = service ? WideToUtf8(service) : std::string{};
        const uint16_t port = svcUtf8.empty() ? 0 : ParseServicePort(svcUtf8, "tcp");
        const int fam = hints ? hints->ai_family : AF_UNSPEC;
        std::string fakeNode;
        if (TrySynthesizeVirtualNode(hostUtf8, port, fam, &fakeNode)) {
            const std::wstring fakeWide = Utf8ToWide(fakeNode);
            const int rc = orig(fakeWide.c_str(), service, hints, result);
            if (rc == 0) return 0;
            RuntimeLog::Warn("DNS(W): FakeIP 回填失败 rc=" + std::to_string(rc) + "，回退原始解析 " + hostUtf8);
        }
    }
    return orig(node, service, hints, result);
}

hostent* WSAAPI DetourGetHostByName(const char* name) {
    auto orig = State().orig.getHostByName;
    if (!orig) return nullptr;

    if (name && *name) {
        std::string fakeNode;
        if (TrySynthesizeVirtualNode(name, 0, AF_INET, &fakeNode)) {
            return orig(fakeNode.c_str());
        }
    }
    return orig(name);
}

} // namespace codex_proxy::intercept
