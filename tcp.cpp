#include "include/tcp.hpp"
#include "include/parsing.hpp"
#include <cstdint>
#include <iostream>
#include <span>

// https://datatracker.ietf.org/doc/html/rfc9293
TcpPacket::TcpPacket(std::span<const uint8_t> packet)
    : source_port(read_u16(packet, 0)), destination_port(read_u16(packet, 2)),
      seq(read_u32(packet, 4)), ack(read_u32(packet, 8)), doffset_rsrvd(packet[12]),
      control_flags(static_cast<unsigned long long>(packet[13])), window(read_u16(packet, 14)),
      checksum(read_u16(packet, 16)), urgent_ptr(read_u16(packet, 18)) {

    int doffset{doffset_rsrvd >> 4};
    if (doffset > 5) {
        options = std::optional<std::span<const uint8_t>>{packet.subspan(20, (doffset * 4) - 20)};
    } else {
        options = std::nullopt;
    }
    std::cout << doffset << packet.size() << std::endl;
    data = packet.subspan(doffset * 4);
}

// the ISN is randomly set so that you can't just inject arbitrary TCP data also so that you can't
// ghost packets
void TcpPacket::print_seq() {
    if (control_flags[1]) {
        std::cout << std::format("SYN set, ISN: {}\n", seq);
    } else {
        std::cout << std::format("seq: {}\n", seq);
    }
}

std::span<const uint8_t> TcpPacket::get_data() { return data; }

int TcpPacket::get_destination_port() { return destination_port; }
int TcpPacket::get_source_port() { return source_port; }
