#include "Loopback.hpp"
#include "Property.hpp"
#include "transport/Socks5UdpRelay.hpp"
#include <thread>

using namespace codex_proxy;
using namespace property;

namespace {
void Datagrams() {
    using namespace udp_relay;
    std::vector<uint8_t> packet, tcp;
    DecodedDatagram decoded;
    for (trial = 1; trial <= 257; ++trial) {
        const bool domain = trial <= 255;
        const std::string host = domain ? std::string(trial, 'x') :
                                 (trial == 256 ? "203.0.113.8" : "2001:db8::5");
        const size_t header = domain ? 7 + trial : trial == 256 ? 10 : 22;
        const auto port = static_cast<uint16_t>(rng());
        CHECK(header <= kMaxDatagramHeaderBytes);
        CHECK(tunnel::EncodeSocks5Header(host, port, tunnel::socks5_proto::kCmdConnect, 0, tcp));
        CHECK(tcp[0] == 5 && tcp[1] == 1 && tcp[2] == 0 && tcp.size() == header);
        for (uint32_t n : {0u, 1u, Pick(2048)}) {
            std::vector<uint8_t> payload(n);
            for (auto& byte : payload) byte = static_cast<uint8_t>(rng());
            CHECK(EncodeDatagram(host, port, payload.data(), n, &packet));
            CHECK(packet.size() == header + n);
            CHECK(std::equal(tcp.begin()+3, tcp.end(), packet.begin()+3));
            CHECK(packet[header-2] == port >> 8 && packet[header-1] == (port & 255));
            if (domain) {
                CHECK(packet[3] == 3 && packet[4] == trial);
                CHECK(std::equal(host.begin(), host.end(), packet.begin()+5));
            }
            CHECK(DecodeDatagram(packet.data(), packet.size(), &decoded));
            CHECK(decoded.payload == packet.data() + header && decoded.payloadLen == n);
            CHECK(std::equal(payload.begin(), payload.end(), decoded.payload));
            if (domain) {
                CHECK(decoded.sourceAddrLen == 0);
            } else {
                char text[INET6_ADDRSTRLEN];
                if (trial == 256) {
                    auto& a = reinterpret_cast<const sockaddr_in&>(decoded.sourceAddr);
                    CHECK(a.sin_family == AF_INET && ntohs(a.sin_port) == port);
                    CHECK(inet_ntop(AF_INET, &a.sin_addr, text, sizeof(text)));
                } else {
                    auto& a = reinterpret_cast<const sockaddr_in6&>(decoded.sourceAddr);
                    CHECK(a.sin6_family == AF_INET6 && ntohs(a.sin6_port) == port);
                    CHECK(inet_ntop(AF_INET6, &a.sin6_addr, text, sizeof(text)));
                }
                CHECK(host == text);
            }
            for (size_t cut = 0; cut < header; ++cut) {
                CHECK(!DecodeDatagram(packet.data(), cut, &decoded));
                CHECK(!decoded.payload && !decoded.payloadLen && !decoded.sourceAddrLen);
            }
            for (size_t i = 0; i < 4; ++i) {
                const auto saved = packet[i];
                packet[i] = 255;
                CHECK(!DecodeDatagram(packet.data(), packet.size(), &decoded));
                packet[i] = saved;
            }
        }
    }
    for (const auto& bad : {std::string{}, std::string(256, 'x'), std::string("a\0b", 3)})
        CHECK(!EncodeDatagram(bad, 443, nullptr, 0, &packet) && packet.empty());
    CHECK(!EncodeDatagram("demo", 443, nullptr, 1, &packet));
    const uint8_t emptyName[10] = {0, 0, 0, 3};
    CHECK(!DecodeDatagram(emptyName, sizeof(emptyName), &decoded));
}

void Frames() {
    loopback::Pair pair;
    const std::string delimiter = "\r\n\r\n";
    std::string got;
    for (trial = 0; trial < 128; ++trial) {
        const auto header = std::string(trial ? Pick(2045) : 2044, 'x') + delimiter;
        std::string after(1 + Pick(40), '\0');
        for (auto& byte : after) byte = static_cast<char>(rng());
        after += delimiter;
        pair.Send(header + after);
        CHECK(net::RecvUntilDelimiter(pair.reader, &got, delimiter, 3000, 2048) && got == header);
        std::string tail(after.size(), ' ');
        CHECK(net::RecvExact(pair.reader, reinterpret_cast<uint8_t*>(tail.data()), int(tail.size()), 3000));
        CHECK(tail == after);
    }
    u_long nonblocking = 1;
    CHECK(ioctlsocket(pair.reader, FIONBIO, &nonblocking) == 0);
    for (auto marker : {std::string("\r\n\r\n"), std::string("abab"), std::string("\0x\0", 3)}) {
        for (trial = 1; trial < marker.size(); ++trial) {
            const auto head = std::string("response") + marker.substr(0, trial);
            pair.Send(head);
            CHECK(net::PollSocketReady(pair.reader, false, 3000));
            // Force a real split: release the remainder only once the first
            // chunk has been consumed. A bounded wait also catches deadlocks.
            std::thread sender([&] {
                const auto start = GetTickCount64();
                for (;;) {
                    u_long bytes = 0;
                    CHECK(ioctlsocket(pair.reader, FIONREAD, &bytes) == 0);
                    if (bytes == 0) break;
                    CHECK(GetTickCount64() - start < 3000);
                    std::this_thread::yield();
                }
                pair.Send(marker.substr(trial) + "!");
            });
            CHECK(net::RecvUntilDelimiter(pair.reader, &got, marker, 3000, 32));
            sender.join();
            CHECK(got == "response" + marker);
            uint8_t next = 0;
            CHECK(net::RecvExact(pair.reader, &next, 1, 3000) && next == '!');
        }
    }
    pair.Send("12345!");
    CHECK(!net::RecvUntilDelimiter(pair.reader, &got, "!", 3000, 5));
    CHECK(WSAGetLastError() == WSAEMSGSIZE && got == "12345");
    CHECK(net::RecvUntilDelimiter(pair.reader, &got, "!", 3000, 1) && got == "!");
    CHECK(!net::RecvUntilDelimiter(pair.reader, &got, "", 3000, 4) && WSAGetLastError() == WSAEINVAL);
    CHECK(!net::RecvUntilDelimiter(pair.reader, &got, "!", 20, 5));
    CHECK(WSAGetLastError() == WSAETIMEDOUT && got.empty());
    pair.Send("abc");
    CHECK(shutdown(pair.writer, SD_SEND) == 0);
    CHECK(!net::RecvUntilDelimiter(pair.reader, &got, "!", 3000, 32));
    CHECK(WSAGetLastError() == WSAECONNRESET && got == "abc");
}

void Protocols() {
    for (trial = 100; trial <= 999; ++trial) {
        auto code = std::to_string(trial);
        CHECK(tunnel::HttpStatusCode("HTTP/1.1 " + code + " OK\r\n\r\n") == int(trial));
        CHECK(tunnel::HttpStatusCode("HTTP/1.0  " + code + "\r\n\r\n") == int(trial));
        CHECK(tunnel::HttpStatusCode("HTTP/1.1 " + code + "0 OK\r\n\r\n") < 0);
        CHECK(tunnel::HttpStatusCode("BAD " + code + " OK\r\n\r\n") < 0);
    }
    CHECK(tunnel::HttpStatusCode("HTTP/1.1\r\nX: 200 OK") < 0);
    for (trial = 0; trial < 520; ++trial) {
        std::string data(trial, 0);
        for (auto& c : data) c = static_cast<char>(rng());
        const auto text = tunnel::EncodeBase64(data);
        CHECK(text.size() == (trial + 2) / 3 * 4);
        // Independent streaming decoder, including embedded NULs and high bytes.
        const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        uint32_t bits = 0, count = 0;
        std::string decoded;
        size_t pad = 0;
        for (char c : text) {
            if (c == '=') { ++pad; continue; }
            auto digit = alphabet.find(c);
            CHECK(digit != alphabet.npos && !pad);
            bits = (bits << 6) | uint32_t(digit);
            count += 6;
            if (count >= 8) {
                count -= 8;
                decoded.push_back(char(bits >> count));
            }
        }
        CHECK(pad == (3-trial%3)%3 && data == decoded && !(bits & ((1u << count)-1)));
    }
}

void Handshakes() {
    RuntimeLog::SetLevel(LogSeverity::Error);
    for (int version : {0, 1, 2, 255}) {
        loopback::Pair pair;
        UpstreamEndpoint fixture;
        fixture.username = "x";
        fixture.password = "y";
        pair.Send(std::string{char(5), char(2), char(version), char(0)});
        CHECK(tunnel::NegotiateSocks5Auth(pair.reader, fixture, 3000, 3000) == (version == 1));
    }
    for (int reserved : {0, 1, 255}) {
        loopback::Pair pair;
        std::string reply{char(5), char(0), char(5), char(0), char(reserved), char(1)};
        pair.Send(reply + std::string(6, '\0') + "!");
        CHECK(tunnel::OpenSocks5TcpTunnel(pair.reader, "peer.test", 443) == (reserved == 0));
        uint8_t next = 0;
        if (!reserved) CHECK(net::RecvExact(pair.reader, &next, 1, 3000) && next == '!');
    }
    for (const auto code : {"200", "2001", "403"}) {
        loopback::Pair pair;
        pair.Send(std::string("HTTP/1.1 ") + code + " OK\r\n\r\n!");
        CHECK(tunnel::OpenHttpConnectTunnel(pair.reader, "peer.test", 443) == (std::string(code) == "200"));
        uint8_t next = 0;
        CHECK(net::RecvExact(pair.reader, &next, 1, 3000) && next == '!');
    }
}

void BoundAddresses() {
    // TCP consumes exactly one reply. UDP also recovers the relay address or
    // falls back to the control peer for domains and unspecified addresses.
    for (trial = 0; trial < 36; ++trial) {
        const bool domain = trial % 3 == 0, v6 = trial % 3 == 2;
        const int size = domain ? (trial ? trial == 3 ? 255 : Pick(256) : 0) : v6 ? 16 : 4;
        const bool unspecified = trial % 2 == 0;
        std::string addr(size, 0);
        if (!unspecified) for (char& c : addr) c = char(1 + Pick(255));
        const auto port = uint16_t(rng());
        std::string reply{5, 0, 5, 0, 0, char(domain ? 3 : v6 ? 4 : 1)};
        if (domain) reply.push_back(char(size));
        reply += addr + std::string{char(port >> 8), char(port), '!'};
        for (bool udp : {false, true}) {
            loopback::Pair pair;
            pair.Send(reply);
            if (udp) {
                sockaddr_in6 local{};
                local.sin6_family = AF_INET6;
                local.sin6_port = htons(port);
                local.sin6_addr.u.Byte[15] = 1;
                udp_relay::AssociateSession session;
                CHECK(udp_relay::EstablishAssociate(pair.reader, reinterpret_cast<sockaddr*>(&local), sizeof(local), &session));
                const auto& endpoint = session.relayEndpoint;
                if (domain || unspecified || !v6) {
                    auto& a = reinterpret_cast<const sockaddr_in&>(endpoint);
                    CHECK(endpoint.ss_family == AF_INET && session.relayEndpointLen == sizeof(a) && ntohs(a.sin_port) == port);
                    if (domain || unspecified) CHECK(a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
                    else CHECK(std::memcmp(&a.sin_addr, addr.data(), 4) == 0);
                } else {
                    auto& a = reinterpret_cast<const sockaddr_in6&>(endpoint);
                    CHECK(endpoint.ss_family == AF_INET6 && session.relayEndpointLen == sizeof(a) && ntohs(a.sin6_port) == port);
                    CHECK(std::memcmp(&a.sin6_addr, addr.data(), 16) == 0);
                }
                uint8_t sent[25];
                CHECK(net::RecvExact(pair.writer, sent, sizeof(sent), 3000));
                const uint8_t head[] = {5,1,0,5,3,0,4};
                CHECK(std::memcmp(head, sent, sizeof(head)) == 0);
                CHECK(std::memcmp(sent + 7, &local.sin6_addr, 16) == 0);
                CHECK(std::memcmp(sent + 23, &local.sin6_port, 2) == 0);
            } else {
                CHECK(tunnel::OpenSocks5TcpTunnel(pair.reader, "peer.test", 443));
            }
            uint8_t sentinel = 0;
            CHECK(net::RecvExact(pair.reader, &sentinel, 1, 3000) && sentinel == '!');
        }
    }
}

void Cooldowns() {
    for (trial = 0; trial < 400; ++trial) {
        const uint64_t duration = Pick(120000);
        uint64_t now = UINT64_MAX - Pick(100000), since = duration;
        net::UdpBackoffGate gate(duration);
        for (int i = 0; i < 200; ++i) {
            const uint64_t step = Pick(40000);
            now += step;
            since += step;
            CHECK(gate.IsCoolingDown(now) == (since < duration));
            if (Pick(4) == 0) {
                gate.NoteSuccess();
                since = duration;
            } else if (Pick(2)) {
                CHECK(gate.NoteFailure(now) == (since >= duration));
                since = 0;
            }
            CHECK(gate.IsCoolingDown(now) == (since < duration));
        }
    }
    using U = UdpDisposition;
    for (std::string mode : {"block", "direct", "proxy", "auto", "invalid", ""})
        for (std::string type : {"socks5", "http", "invalid"})
            for (std::string fallback : {"block", "direct", "invalid"}) {
                const auto expected = mode == "direct" ? U::Direct : mode == "proxy" ? U::Proxy :
                    mode != "auto" ? U::Block : type == "socks5" ? U::Proxy :
                    fallback == "direct" ? U::Direct : U::Block;
                CHECK(ResolveUdpDisposition(mode, type, fallback) == expected);
            }
}
} // namespace

int main() {
    loopback::Winsock sockets;
    Datagrams();
    Frames();
    Protocols();
    Handshakes();
    BoundAddresses();
    Cooldowns();
}
