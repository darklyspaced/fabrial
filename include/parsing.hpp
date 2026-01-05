#include <cassert>
#include <cstdint>
#include <span>

uint16_t read_u16(std::span<const uint8_t> s, size_t begin);
uint32_t read_u32(std::span<const uint8_t> s, size_t begin);
