// Release-only microbenchmarks. Run both versions on the same idle machine.
#include "Loopback.hpp"
#include "transport/Socks5UdpRelay.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <random>
#include <thread>
#include <vector>

using namespace codex_proxy;
using Clock = std::chrono::steady_clock;

namespace {
volatile size_t checksum = 0;

template<class Sample>
void Report(const std::string& name, int count, Sample sample) {
    std::vector<double> times;
    sample(); // warm-up
    for (int i = 0; i < 7; ++i) times.push_back(sample() / count);
    std::sort(times.begin(), times.end());
    std::cout << name << ',' << count << ',' << times.front() << ',' << times[3] << ','
              << times.back() << ',' << checksum << std::endl;
}

template<class F>
void Batch(const std::string& name, int count, F op) {
    Report(name, count, [&] {
        size_t sum = 0;
        const auto t0 = Clock::now();
        for (int i = 0; i < count; ++i) sum += op(i);
        const auto elapsed = Clock::now() - t0;
        checksum += sum;
        return std::chrono::duration<double, std::nano>(elapsed).count();
    });
}

void Routes(int n) {
    PolicyEngine engine;
    RouteRuleSpec rule;
    rule.name = "allow";
    rule.action = "direct";
    for (int i = 0; i < n; ++i) rule.domains.push_back("name-" + std::to_string(i) + ".test");
    if (n) engine.routing.entries.push_back(rule);
    engine.Compile();
    std::mt19937 random(427);
    std::vector<std::string> inputs;
    for (int i = 0; i < 512; ++i) {
        inputs.push_back(n && i % 2 ? rule.domains[random() % n] :
                         "remote-" + std::to_string(i) + ".example.test");
    }
    Batch("route_domains_" + std::to_string(n), n > 256 ? 2000 : 100000, [&](int i) {
        const auto v = engine.Evaluate(inputs[i % inputs.size()], "", false, 443, "tcp");
        return v.action.size() + v.matchedRule + v.ruleName.size();
    });
    if (n) return;
    Batch("route_default_v4", 100000, [&](int i) {
        auto v = engine.Evaluate(inputs[i % inputs.size()], i % 2 ? "10.0.1.2" : "198.18.2.3", false, 443, "tcp");
        return v.action.size() + v.matchedRule + v.ruleName.size();
    });
    Batch("route_default_v6", 100000, [&](int i) {
        auto v = engine.Evaluate("", i % 2 ? "fe80::1" : "2001:db8::5", true, 443, "udp");
        return v.action.size() + v.matchedRule + v.ruleName.size();
    });
    for (const int family : {AF_INET, AF_INET6}) {
        sockaddr_storage addresses[2]{};
        for (int i = 0; i < 2; ++i) {
            auto& a = addresses[i];
            a.ss_family = static_cast<ADDRESS_FAMILY>(family);
            if (family == AF_INET) {
                auto& v4 = reinterpret_cast<sockaddr_in&>(a);
                loopback::Check(inet_pton(family, i ? "10.0.1.2" : "198.18.2.3", &v4.sin_addr) == 1, "IPv4");
            } else {
                auto& v6 = reinterpret_cast<sockaddr_in6&>(a);
                loopback::Check(inet_pton(family, i ? "fe80::1" : "2001:db8::5", &v6.sin6_addr) == 1, "IPv6");
            }
        }
        Batch(family == AF_INET ? "route_socket_v4" : "route_socket_v6", 100000, [&](int i) {
            auto* sa = reinterpret_cast<const sockaddr*>(&addresses[i%2]);
#ifdef PROXY_BASELINE
            // Old ExtractIpFromSockaddr + Evaluate for non-mapped addresses.
            char text[INET6_ADDRSTRLEN]{};
            const void* ip = family == AF_INET
                ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(sa)->sin_addr)
                : static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(sa)->sin6_addr);
            auto v = engine.Evaluate("", inet_ntop(family, ip, text, sizeof(text)), family == AF_INET6, 443, "udp");
#else
            auto v = engine.EvaluateEndpoint("", sa, 443, "udp");
#endif
            return v.action.size() + v.matchedRule + v.ruleName.size();
        });
    }
    Batch("loopback_domain", 100000, [&](int i) {
        return net::IsLoopbackHostname(inputs[i % inputs.size()]);
    });
    std::vector<uint8_t> packet, payload(1024, 42);
    Batch("udp_domain_1k", 50000, [&](int i) {
        bool ok = udp_relay::EncodeDatagram(inputs[i % inputs.size()], 443, payload.data(), payload.size(), &packet);
        return packet.size() + ok + packet.back();
    });
}

void Headers(size_t bytes) {
    loopback::Pair pair;
    std::string header = "HTTP/1.1 200 OK\r\nX-Test: ";
    header += std::string(bytes - header.size() - 4, 'x') + "\r\n\r\n";
    const int count = bytes > 512 ? 40 : 120;
    std::string out;
    Report("http_rx_" + std::to_string(bytes), count, [&] {
        Clock::duration total{};
        for (int i = 0; i < count; ++i) {
            pair.Send(header);
            const auto t0 = Clock::now();
            const bool ok = net::RecvUntilDelimiter(pair.reader, &out, "\r\n\r\n", 3000, 2048);
            total += Clock::now() - t0;
            loopback::Check(ok && out == header, "header");
            checksum += out.size();
        }
        return std::chrono::duration<double, std::nano>(total).count();
    });
}
// Measure greeting, CONNECT and the reply on a local TCP stream. Scripted
// peer reuses the stream between iterations, without DNS or Internet access.
void Socks(bool logging) {
    constexpr int count = 100;
    RuntimeLog::SetLevel(logging ? LogSeverity::Info : LogSeverity::Error);
    Report(logging ? "socks5_handshake_info" : "socks5_handshake_error", count, [=] {
        loopback::Pair pair;
        std::thread server([&] {
            uint8_t buf[64];
            for (int i = 0; i < count; ++i) {
                loopback::Check(net::RecvExact(pair.reader, buf, 3, 3000) && buf[0] == 5, "greeting");
                loopback::Check(net::SendExact(pair.reader, "\x05\0", 2, 3000), "method");
                loopback::Check(net::RecvExact(pair.reader, buf, 16, 3000) && buf[1] == 1 && buf[4] == 9, "request");
                loopback::Check(net::SendExact(pair.reader, "\x05\0\0\x01\0\0\0\0\0\0", 10, 3000), "reply");
            }
        });
        const auto t0 = Clock::now();
        for (int i = 0; i < count; ++i) {
            loopback::Check(tunnel::OpenSocks5TcpTunnel(pair.writer, "peer.test", 443), "tunnel");
            checksum += 1;
        }
        const auto elapsed = Clock::now() - t0;
        server.join();
        return std::chrono::duration<double, std::nano>(elapsed).count();
    });
}
} // namespace

int main() {
    loopback::Winsock startup;
    RuntimeLog::SetLevel(LogSeverity::Error);
    std::cout << "scenario,operations,min_ns,median_ns,max_ns,checksum\n";
    for (int n : {0, 16, 4096}) Routes(n);
    for (size_t n : {64, 512, 2048}) Headers(n);
    Socks(false);
    Socks(true);
}
