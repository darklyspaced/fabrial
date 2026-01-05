#pragma once

#include <bitset>
#include <cstdint>
#include <optional>
#include <span>

class TCB {};

class TcpPacket {
  public:
    TcpPacket(std::span<const uint8_t>);
    int get_source_port();
    int get_destination_port();
    std::span<const uint8_t> get_data();
    void print_seq();

  private:
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t seq;
    uint32_t ack;
    // high = doffset, low = rsrvd
    uint8_t doffset_rsrvd;
    std::bitset<8> control_flags;
    uint16_t window;
    // TODO: RFC 9293 the TCP checksum must be checked by the receiver
    uint16_t checksum;
    uint16_t urgent_ptr;
    // size(Options) == (DOffset-5)*32. defined when DOffset > 5
    std::optional<std::span<const uint8_t>> options;
    std::span<const uint8_t> data;
};
