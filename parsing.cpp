#include <cassert>
#include <cstdint>
#include <span>
#include <vector>

#include "include/parsing.hpp"

uint32_t read_u32(std::span<const uint8_t> s, size_t begin) {
    assert(begin + 3 < s.size());
    std::span<const uint8_t> ss = s.subspan(begin, 4);
    return (ss[0] << 24) | (ss[1] << 16) | (ss[2] << 8) | ss[3];
}

uint16_t read_u16(std::span<const uint8_t> s, size_t begin) {
    assert(begin + 1 < s.size());
    std::span<const uint8_t> ss = s.subspan(begin, 2);
    return (ss[0] << 8) | ss[1];
}

std::vector<uint8_t> BufWriter::finish() && { return std::move(buf); }
void BufWriter::write(std::span<const uint8_t> x) { buf.insert(buf.end(), x.begin(), x.end()); }
