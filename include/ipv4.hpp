#pragma once

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <format>
#include <span>

struct IPv4Addr {
    /// the four parts of the addr
    std::tuple<uint8_t, uint8_t, uint8_t, uint8_t> addr;

    constexpr IPv4Addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d);
};

template <> struct std::formatter<IPv4Addr> {
    constexpr auto parse(std::format_parse_context& ctx) { return ctx.begin(); }
    auto format(const IPv4Addr& obj, std::format_context& ctx) const {
        return std::format_to(ctx.out(), "{}.{}.{}.{}", std::get<0>(obj.addr),
                              std::get<1>(obj.addr), std::get<2>(obj.addr), std::get<3>(obj.addr));
    }
};

// https://datatracker.ietf.org/doc/html/rfc791
// supports everything but options which are skipped over for now.
//
// Lifetime: the passed in span<uint8_t> must live for at least as long as the entire duration that
// the IPv4Packet does
class IPv4Packet {
  public:
    IPv4Packet(std::span<const uint8_t> packet);

    IPv4Addr source();
    IPv4Addr destination();
    uint8_t get_protocol();
    std::span<const uint8_t> get_body();

    // this would probably make the data packing a bit better and make less padding but i'd have
    // to investigate to see
  private:
    // not std::byte since std::byte != 8 bits on all platforms (just 99%)
    // 4 high bits are version, low 4 bits are ihl
    uint8_t version_ihl{};
    uint8_t tos{};
    uint16_t total_length{};
    uint16_t identification{};
    // 3 high bits are flags, low 13 bits are fragment offset
    uint16_t flags_fragoffset{};
    uint8_t time_to_live{};
    uint8_t protocol{};
    uint16_t header_cksum{};
    IPv4Addr source_address;
    IPv4Addr destination_address;
    std::span<const uint8_t> body{};
};
