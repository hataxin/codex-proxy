#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

#include "RuntimeLog.hpp"

namespace codex_proxy {

// Input is a complete sockaddr of the indicated family. Keep the address in
// network order so both IPv4 and IPv4-mapped sockets use the same FakeIP key.
inline std::optional<uint32_t> Ipv4NetworkOrder(const sockaddr* sa) {
    if (!sa) return {};
    if (sa->sa_family == AF_INET) return reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr;
    if (sa->sa_family != AF_INET6) return {};
    const auto& addr = reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr;
    if (!IN6_IS_ADDR_V4MAPPED(&addr)) return {};
    uint32_t v4;
    std::memcpy(&v4, &addr.u.Byte[12], sizeof(v4));
    return v4;
}

enum class UdpDisposition {
    Block,
    Direct,
    Proxy,
};

inline UdpDisposition ResolveUdpDisposition(
    std::string_view udpMode,
    std::string_view proxyType,
    std::string_view fallbackMode) {
    if (udpMode == "direct") return UdpDisposition::Direct;
    if (udpMode == "proxy") return UdpDisposition::Proxy;
    if (udpMode == "auto") {
        if (proxyType == "socks5") return UdpDisposition::Proxy;
        return fallbackMode == "direct" ? UdpDisposition::Direct : UdpDisposition::Block;
    }
    return UdpDisposition::Block;
}

inline const char* UdpDispositionLabel(UdpDisposition action) {
    switch (action) {
        case UdpDisposition::Direct: return "direct";
        case UdpDisposition::Proxy:  return "proxy";
        case UdpDisposition::Block:
        default:                     return "block";
    }
}

struct RouteRuleSpec {
    std::string name;
    bool enabled = true;
    std::string action = "proxy";
    int priority = 0;
    std::vector<std::string> cidrsV4;
    std::vector<std::string> cidrsV6;
    std::vector<std::string> domains;
    std::vector<std::string> ports;
    std::vector<std::string> protocols;
};

struct RouteTableConfig {
    bool enabled = true;
    std::string priorityMode = "order";
    std::string defaultAction = "proxy";
    bool bypassPrivateNetworks = true;
    std::vector<RouteRuleSpec> entries;
};

struct Ipv4Prefix {
    uint32_t networkHostOrder = 0;
    uint32_t maskHostOrder = 0;

    uint64_t AddressCount() const { return (uint64_t{1} << 32) - maskHostOrder; }
};

struct Ipv6Prefix {
    std::array<uint8_t, 16> bytes{};
    int prefixBits = 0;
};

struct PortSpan {
    uint16_t minPort = 0;
    uint16_t maxPort = 0;
};

struct CompileStats {
    size_t validV4 = 0;
    size_t validV6 = 0;
    size_t validPorts = 0;
    size_t skippedV4 = 0;
    size_t skippedV6 = 0;
    size_t skippedPorts = 0;

    size_t TotalSkipped() const { return skippedV4 + skippedV6 + skippedPorts; }
};

struct RouteVerdict {
    bool matchedRule = false;
    std::string action = "proxy";
    std::string ruleName;
};

class PolicyEngine {
public:
    std::vector<uint16_t> allowedPorts = {80, 443};
    std::string dnsMode = "direct";
    std::string ipv6Mode = "proxy";
    std::string udpMode = "auto";
    std::string udpFallback = "block";
    RouteTableConfig routing;
    CompileStats stats;

    static std::string_view Trim(std::string_view sv) {
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
        return sv;
    }

    static std::string Lowercase(std::string_view sv) {
        std::string out;
        out.reserve(sv.size());
        for (char c : sv) {
            out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        return out;
    }

    static bool ParseUnsigned(std::string_view text, uint32_t* out, int radix = 10) {
        if (!out) return false;
        text = Trim(text);
        if (text.empty()) return false;
        uint32_t val = 0;
        const auto res = std::from_chars(text.data(), text.data() + text.size(), val, radix);
        if (res.ec != std::errc() || res.ptr != text.data() + text.size()) return false;
        *out = val;
        return true;
    }

    static bool ParseIpv4Address(std::string_view text, uint32_t* hostOrderOut) {
        if (!hostOrderOut) return false;
        text = Trim(text);
        uint32_t address = 0;
        for (int i = 0; i < 4; ++i) {
            const auto dot = text.find('.');
            if ((dot == text.npos) != (i == 3)) return false;
            const auto part = text.substr(0, dot);
            if (part.empty() || part.size() > 3) return false;
            uint32_t octet = 0;
            const auto end = part.data() + part.size();
            const auto result = std::from_chars(part.data(), end, octet);
            if (result.ptr != end || octet > 255) return false;
            address = (address << 8) | octet;
            if (i != 3) text.remove_prefix(dot + 1);
        }
        *hostOrderOut = address;
        return true;
    }

    static bool ParseIpv6Address(std::string_view text, std::array<uint8_t, 16>* bytesOut) {
        text = Trim(text);
        if (!bytesOut || text.empty() || text.size() >= INET6_ADDRSTRLEN ||
            text.find('\0') != text.npos) return false;
        char literal[INET6_ADDRSTRLEN];
        std::memcpy(literal, text.data(), text.size());
        literal[text.size()] = '\0';
        in6_addr parsed{};
        if (InetPtonA(AF_INET6, literal, &parsed) != 1) return false;
        std::memcpy(bytesOut->data(), &parsed, sizeof(parsed));
        return true;
    }

    static bool ParseCidrV4(std::string_view cidr, Ipv4Prefix* out) {
        if (!out) return false;
        const size_t slash = cidr.find('/');
        if (slash == std::string_view::npos) return false;
        uint32_t bits = 0;
        uint32_t ip = 0;
        if (!ParseUnsigned(cidr.substr(slash + 1), &bits, 10) || bits > 32) return false;
        if (!ParseIpv4Address(cidr.substr(0, slash), &ip)) return false;
        const uint32_t mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
        out->maskHostOrder = mask;
        out->networkHostOrder = ip & mask;
        return true;
    }

    static bool ParseCidrV6(std::string_view cidr, Ipv6Prefix* out) {
        if (!out) return false;
        const size_t slash = cidr.find('/');
        if (slash == std::string_view::npos) return false;
        uint32_t bits = 0;
        std::array<uint8_t, 16> raw{};
        if (!ParseUnsigned(cidr.substr(slash + 1), &bits, 10) || bits > 128) return false;
        if (!ParseIpv6Address(cidr.substr(0, slash), &raw)) return false;

        out->bytes = raw;
        out->prefixBits = static_cast<int>(bits);
        if (bits < 128) {
            out->bytes[bits / 8] &= static_cast<uint8_t>(0xFFu << (8 - bits % 8));
            std::fill(out->bytes.begin() + bits / 8 + 1, out->bytes.end(), 0);
        }
        return true;
    }

    static bool MatchesPrefixV4(uint32_t ipHostOrder, const Ipv4Prefix& prefix) {
        return (ipHostOrder & prefix.maskHostOrder) == prefix.networkHostOrder;
    }

    static bool MatchesPrefixV6(const std::array<uint8_t, 16>& ip, const Ipv6Prefix& prefix) {
        if (prefix.prefixBits < 0 || prefix.prefixBits > 128) return false;
        const size_t fullBytes = static_cast<size_t>(prefix.prefixBits / 8);
        const size_t remBits = static_cast<size_t>(prefix.prefixBits % 8);
        for (size_t i = 0; i < fullBytes; ++i) {
            if (ip[i] != prefix.bytes[i]) return false;
        }
        if (remBits == 0) return true;
        const uint8_t mask = static_cast<uint8_t>(0xFFu << (8 - remBits));
        return (ip[fullBytes] & mask) == (prefix.bytes[fullBytes] & mask);
    }

    static bool ParsePortSpan(std::string_view token, PortSpan* out) {
        if (!out) return false;
        const size_t dash = token.find('-');
        uint32_t lo = 0;
        if (!ParseUnsigned(token.substr(0, dash), &lo)) return false;
        uint32_t hi = lo;
        if (dash != token.npos && !ParseUnsigned(token.substr(dash + 1), &hi)) return false;
        if (lo > 65535 || hi > 65535) return false;
        if (lo > hi) std::swap(lo, hi);
        out->minPort = static_cast<uint16_t>(lo);
        out->maxPort = static_cast<uint16_t>(hi);
        return true;
    }

    static bool MatchesDomain(std::string_view pattern, std::string_view host) {
        if (pattern.empty() || host.empty()) return false;
        const bool wildcard = pattern.find('*') != std::string_view::npos ||
                              pattern.find('?') != std::string_view::npos;
        if (!wildcard && pattern.front() == '.') {
            const std::string_view root = pattern.substr(1);
            if (host == root) return true;
            return host.size() > pattern.size() &&
                   host.compare(host.size() - pattern.size(), pattern.size(), pattern) == 0;
        }
        if (!wildcard) return host == pattern;

        size_t pi = 0, hi = 0, starIdx = std::string_view::npos, retryHi = 0;
        while (hi < host.size()) {
            if (pi < pattern.size() && (pattern[pi] == '?' || (pattern[pi] != '*' && pattern[pi] == host[hi]))) {
                ++pi;
                ++hi;
            } else if (pi < pattern.size() && pattern[pi] == '*') {
                starIdx = pi++;
                retryHi = hi;
            } else if (starIdx != std::string_view::npos) {
                pi = starIdx + 1;
                hi = ++retryHi;
            } else {
                return false;
            }
        }
        while (pi < pattern.size() && pattern[pi] == '*') ++pi;
        return pi == pattern.size();
    }

    bool IsPortPermitted(uint16_t port) const {
        if (allowedPorts.empty()) return true;
        return std::binary_search(allowedPorts.begin(), allowedPorts.end(), port);
    }

    void Compile() {
        compiled_.clear();
        exact_.clear();
        residual_.clear();
        hasPatterns_ = false;
        hasPrefixes_ = false;
        stats = {};
        std::sort(allowedPorts.begin(), allowedPorts.end());
        allowedPorts.erase(std::unique(allowedPorts.begin(), allowedPorts.end()), allowedPorts.end());

        RouteRuleSpec lan;
        std::vector<const RouteRuleSpec*> order;
        order.reserve(routing.entries.size() + 1);
        if (routing.bypassPrivateNetworks) {
            lan.name = "default-private";
            lan.action = "direct";
            lan.cidrsV4 = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"};
            lan.cidrsV6 = {"fc00::/7", "fe80::/10", "::1/128"};
            lan.protocols = {"tcp", "udp"};
            order.push_back(&lan);
        }
        for (const auto& spec : routing.entries) order.push_back(&spec);
        if (Lowercase(routing.priorityMode) == "number") {
            std::stable_sort(order.begin(), order.end(), [](const auto* a, const auto* b) {
                return a->priority > b->priority;
            });
        }
        compiled_.reserve(order.size());
        for (const auto* spec : order) CompileRule(*spec);
    }

    RouteVerdict Evaluate(std::string_view host, std::string_view ip, bool ipIsV6,
                          uint16_t port, std::string_view protocol) const {
        return EvaluateImpl(host, ip, ipIsV6, nullptr, port, protocol);
    }

    RouteVerdict EvaluateEndpoint(std::string_view host, const sockaddr* sa,
                                  uint16_t port, std::string_view protocol) const {
        return EvaluateImpl(host, {}, false, sa, port, protocol);
    }

private:
    RouteVerdict EvaluateImpl(std::string_view host, std::string_view ip, bool ipIsV6,
                              const sockaddr* sa, uint16_t port, std::string_view protocol) const {
        RouteVerdict verdict;
        if (routing.defaultAction != "proxy" && Lowercase(routing.defaultAction) == "direct") {
            verdict.action = "direct";
        }
        if (!routing.enabled || compiled_.empty()) return verdict;

        if (!host.empty() && host.back() == '.') host.remove_suffix(1);
        std::string name;
        if (!exact_.empty() || hasPatterns_) name = Lowercase(host);

        uint32_t v4 = 0;
        std::array<uint8_t, 16> v6{};
        bool hasV4 = false, hasV6 = false;
        if (hasPrefixes_ && sa) {
            if (const auto addr = Ipv4NetworkOrder(sa)) {
                v4 = ntohl(*addr);
                hasV4 = true;
            } else if (sa->sa_family == AF_INET6) {
                std::memcpy(v6.data(), &reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr, v6.size());
                hasV6 = true;
            }
        } else if (hasPrefixes_) {
            const auto literal = ip.empty() ? Trim(host) : ip;
            if (!literal.empty()) {
                if (ip.empty() ? literal.find(':') != literal.npos : ipIsV6) {
                    hasV6 = ParseIpv6Address(literal, &v6);
                } else if (!ip.empty() || (literal.front() >= '0' && literal.front() <= '9')) {
                    hasV4 = ParseIpv4Address(literal, &v4);
                }
            }
        }
        if (name.empty() && !hasV4 && !hasV6) return verdict;

        std::string normalized;
        if (protocol != "tcp" && protocol != "udp") {
            normalized = Lowercase(protocol);
            protocol = normalized;
        }
        // Both lists are in stable precedence order. A wildcard or CIDR may
        // outrank an exact hit, even when both belong to the same rule.
        size_t best = compiled_.size();
        if (!name.empty() && !exact_.empty()) {
            if (auto it = exact_.find(name); it != exact_.end()) {
                for (size_t i : it->second) {
                    if (compiled_[i].Accepts(port, protocol)) { best = i; break; }
                }
            }
        }
        for (size_t i : residual_) {
            if (i >= best) break;
            const auto& r = compiled_[i];
            if (!r.Accepts(port, protocol)) continue;
            if ((!name.empty() && std::any_of(r.domains.begin(), r.domains.end(),
                    [&](const auto& d) { return MatchesDomain(d, name); })) ||
                (hasV4 && std::any_of(r.v4.begin(), r.v4.end(),
                    [&](const auto& p) { return MatchesPrefixV4(v4, p); })) ||
                (hasV6 && std::any_of(r.v6.begin(), r.v6.end(),
                    [&](const auto& p) { return MatchesPrefixV6(v6, p); }))) {
                best = i;
                break;
            }
        }
        if (best == compiled_.size()) return verdict;
        const auto& r = compiled_[best];
        return {true, r.action.empty() ? verdict.action : r.action, r.name};
    }

    struct CompiledRule {
        std::string name, action;
        std::vector<Ipv4Prefix> v4;
        std::vector<Ipv6Prefix> v6;
        std::vector<std::string> domains;
        std::vector<PortSpan> ports;
        std::vector<std::string> protocols;

        bool Accepts(uint16_t port, std::string_view protocol) const {
            if (!protocols.empty() && std::find(protocols.begin(), protocols.end(), protocol) == protocols.end())
                return false;
            return ports.empty() || (port && std::any_of(ports.begin(), ports.end(), [port](const PortSpan& s) {
                return s.minPort <= port && port <= s.maxPort;
            }));
        }
    };

    void CompileRule(const RouteRuleSpec& spec) {
        CompiledRule rule;
        rule.name = spec.name.empty() ? "(unnamed)" : spec.name;
        rule.action = Lowercase(spec.action);
        if (!rule.action.empty() && rule.action != "proxy" && rule.action != "direct") {
            RuntimeLog::Warn("路由策略: 忽略非法 action(" + rule.action + "), rule=" + rule.name);
            rule.action.clear();
        }
        auto parse = [&](const auto& tokens, auto& dest, auto parser, size_t& valid, size_t& skipped, const char* label) {
            for (const auto& token : tokens) {
                if (parser(token, &dest.emplace_back())) {
                    ++valid;
                } else {
                    dest.pop_back();
                    ++skipped;
                    RuntimeLog::Warn("路由策略: 无效 " + std::string(label) + "(" + token + "), rule=" + rule.name);
                }
            }
        };
        parse(spec.cidrsV4, rule.v4, ParseCidrV4, stats.validV4, stats.skippedV4, "IPv4 CIDR");
        parse(spec.cidrsV6, rule.v6, ParseCidrV6, stats.validV6, stats.skippedV6, "IPv6 CIDR");
        parse(spec.ports, rule.ports, ParsePortSpan, stats.validPorts, stats.skippedPorts, "端口范围");
        for (const auto& p : spec.protocols) if (!p.empty()) rule.protocols.push_back(Lowercase(p));
        // A nonempty but completely invalid filter must not become a catch-all.
        if (!spec.enabled || (!spec.ports.empty() && rule.ports.empty()) ||
            (!spec.protocols.empty() && rule.protocols.empty())) return;

        const size_t index = compiled_.size();
        for (const auto& d : spec.domains) {
            if (d.empty()) continue;
            if (d.front() == '.' || d.find_first_of("*?") != d.npos) rule.domains.push_back(Lowercase(d));
            else exact_[Lowercase(d)].push_back(index);
        }
        hasPatterns_ |= !rule.domains.empty();
        hasPrefixes_ |= !rule.v4.empty() || !rule.v6.empty();
        if (!rule.domains.empty() || !rule.v4.empty() || !rule.v6.empty()) residual_.push_back(index);
        compiled_.push_back(std::move(rule));
    }

    std::vector<CompiledRule> compiled_;
    std::unordered_map<std::string, std::vector<size_t>> exact_;
    std::vector<size_t> residual_;
    bool hasPatterns_ = false;
    bool hasPrefixes_ = false;
};

} // namespace codex_proxy
