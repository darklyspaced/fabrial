#pragma once

#include <boost/functional/hash.hpp>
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
    bool operator==(const IPv4Addr&) const = default;
    uint32_t to_bytes() const;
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
    IPv4Packet(size_t size, IPv4Addr source, IPv4Addr destination, uint8_t time_to_live,
               uint8_t protocol);

    IPv4Addr source() const;
    IPv4Addr destination() const;
    uint8_t get_protocol() const;
    std::vector<uint8_t> to_bytes() const;
    std::span<const uint8_t> get_body() const;

    void set_checksum();
    void set_body(std::span<const uint8_t> body);

  private:
    // not std::byte since std::byte != 8 bits on all platforms, we want octets
    // 4 high bits are version, low 4 bits are ihl
    uint8_t version_ihl;
    uint8_t tos{}; // for defining things like how important the packet is to be let through for the
                   // network
    uint16_t total_length;
    uint16_t identification{};
    // 3 high bits are flags, low 13 bits are fragment offset
    uint16_t flags_fragoffset{};
    uint8_t time_to_live;
    uint8_t protocol;
    uint16_t header_cksum;
    IPv4Addr source_address;
    IPv4Addr destination_address;
    std::span<const uint8_t> body{};
};
