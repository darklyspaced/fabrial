#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>

#include "include/ipv4.hpp"
#include "include/parsing.hpp"

constexpr IPv4Addr::IPv4Addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d) : addr(a, b, c, d) {}

IPv4Packet::IPv4Packet(std::span<const uint8_t> packet)
    : version_ihl(packet[4]), tos(packet[5]), total_length(read_u16(packet, 6)),
      identification(read_u16(packet, 8)), flags_fragoffset(read_u16(packet, 10)),
      time_to_live(packet[12]), protocol(packet[13]), header_cksum(read_u16(packet, 14)),
      source_address(IPv4Addr(packet[16], packet[17], packet[18], packet[19])),
      destination_address(IPv4Addr(packet[20], packet[21], packet[22], packet[23])) {
    assert((packet[0] << 24) | (packet[1] << 16) | (packet[2] << 8) | packet[3] == 2 &&
           "not ipv4 protocol");

    // ihl == length of header in 32 bit words (so each word is 4 bytes so 4 places)
    size_t header_len = (version_ihl & 0x0f) * 4;
    body = packet.subspan(header_len + 4, (total_length - header_len));
}

IPv4Addr IPv4Packet::source() { return source_address; }
IPv4Addr IPv4Packet::destination() { return destination_address; }
uint8_t IPv4Packet::get_protocol() { return protocol; }
std::span<const uint8_t> IPv4Packet::get_body() { return body; }
