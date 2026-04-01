#include "ipv4.hpp"
#include "tcp.hpp"
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>

uint16_t read_u16(std::span<const uint8_t> s, size_t begin);
uint32_t read_u32(std::span<const uint8_t> s, size_t begin);

class BufWriter {
  public:
    template <std::unsigned_integral T> void write(T x) {
        size_t const width = sizeof(T);
        std::array<uint8_t, width> bytes{};

        for (size_t i{}; i < width; ++i) {
            bytes[width - i - 1] = static_cast<uint8_t>((x >> (8 * i)) & 0xff);
        }

        buf.insert(buf.end(), bytes.begin(), bytes.end());
    }

    void write(std::span<const uint8_t> x);

    // can only be called on a rvalue once the writer has been 'consumed' since this function
    // consumes the inner object as well
    std::vector<uint8_t> finish() &&;

  private:
    std::vector<uint8_t> buf;
};

// from boost
template <class T> inline void hash_combine(std::size_t& s, const T& v) {
    std::hash<T> h;
    // the magic number randomises bits and the shifts make it order sensitive
    // 2^32/phi
    s ^= h(v) + 0x9e3779b9 + (s << 6) + (s >> 2);
}

template <> struct std::hash<Quad> {
    std::size_t operator()(const Quad& q) const noexcept {
        std::size_t seed = 0;
        hash_combine(seed, q.src);
        hash_combine(seed, q.dest);
        hash_combine(seed, q.src_port);
        hash_combine(seed, q.dst_port);
        return seed;
    }
};

// i love cpp... why no #derive() :(
struct TupleHash {
    template <typename... Ts> size_t operator()(std::tuple<Ts...> const& t) const {
        size_t seed{};

        std::apply([&seed](Ts const&... xs) { (hash_combine(seed, xs), ...); }, t);

        return seed;
    }
};

// don't want to just hash via conversion to string otherwise lots of collisions since hash values
// would be close together
template <> struct std::hash<IPv4Addr> {
    std::size_t operator()(const IPv4Addr& q) const {
        TupleHash hash{};
        return hash(q.addr);
    }
};
