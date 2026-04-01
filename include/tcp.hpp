#pragma once

#include "ipv4.hpp"
#include <bitset>
#include <cstdint>
#include <optional>
#include <span>

enum State {
    Closed,
    Listen,
    SynRcvd,
    Estab,
};

//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |          Source Port          |       Destination Port        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                        Sequence Number                        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                    Acknowledgment Number                      |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |  Data |       |C|E|U|A|P|R|S|F|                               |
//  | Offset| Rsrvd |W|C|R|C|S|S|Y|I|            Window             |
//  |       |       |R|E|G|K|H|T|N|N|                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |           Checksum            |         Urgent Pointer        |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                           [Options]                           |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                                                               :
//  :                             Data                              :
//  :                                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
class TcpPacket {
  public:
    TcpPacket(std::span<const uint8_t>);
    // window in octets
    TcpPacket(uint16_t src_port, uint16_t dst_port, uint32_t window, uint32_t seq);

    int get_source_port() const;
    int get_destination_port() const;
    bool syn() const;
    bool get_ack() const;
    int get_seq() const;
    void set_syn();
    void set_ack(uint32_t ack);
    int get_window() const;
    std::vector<uint8_t> to_bytes() const&&;
    std::span<const uint8_t> get_data() const;

    void print_seq();

  private:
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t seq;
    uint32_t ack{};
    // high = doffset, low = rsrvd
    uint8_t doffset_rsrvd;
    std::bitset<8> control_flags{};
    // the amount of octets that are allowed to be in transit before an ack must be recieved to keep
    // sending more
    uint16_t window;
    // TODO: RFC 9293 the TCP checksum must be checked by the receiver
    uint16_t checksum{}; // HACK: undefined for now...

    uint16_t urgent_ptr{}; // only valid when URG is set

    // size(Options) == (DOffset-5)*32. defined when DOffset > 5
    std::optional<std::span<const uint8_t>> options;
    std::span<const uint8_t> data;
};

// State of the send sequence space
//                   1         2          3          4
//              ----------|----------|----------|----------
//                     SND.UNA    SND.NXT    SND.UNA
//                                          +SND.WND
//
//        1 - old sequence numbers that have been acknowledged
//        2 - sequence numbers of unacknowledged data
//        3 - sequence numbers allowed for new data transmission
//        4 - future sequence numbers that are not yet allowed
class SendSequenceSpace {
  public:
    // send unacknowledged
    int una{};
    // send next
    int nxt{};
    // send window
    int wnd{};
    // send urgent pointer
    bool up = false;
    // segment sequence number used for last window update
    int wl1{};
    // segment acknowledgment number used for last window update
    int wl2{};
    // initial send sequence number
    int iss{};
};

//                     1          2          3
//                 ----------|----------|----------
//                        RCV.NXT    RCV.NXT
//                                  +RCV.WND
//
//      1 - old sequence numbers that have been acknowledged
//      2 - sequence numbers allowed for new reception
//      3 - future sequence numbers that are not yet allowed
class RecieveSequenceSpace {

  public:
    // receive next
    int nxt;
    // receive window
    int wnd;
    // receive urgent pointer
    bool up = false;
    // initial receive sequence number
    int irs;

    RecieveSequenceSpace(int nxt, int wnd, int up, int irs) {
        this->nxt = nxt;
        this->wnd = wnd;
        this->up = up;
        this->irs = irs;
    }
};

class TCB {
  public:
    /// expecting a SYN
    void process(int fd, const IPv4Packet packet, const TcpPacket tcp);
    static std::optional<TCB> accept(int fd, const IPv4Packet ip, const TcpPacket tcp);
    static std::optional<TCB> on_packet(int fd, const IPv4Packet ip, const TcpPacket tcp);

  private:
    TCB(RecieveSequenceSpace r, SendSequenceSpace s);
    State state{State::Listen};
    SendSequenceSpace sss = SendSequenceSpace();
    RecieveSequenceSpace rss;
};

struct Quad {
    IPv4Addr src;
    IPv4Addr dest;
    int src_port;
    int dst_port;

    bool operator==(const Quad&) const = default;
};
