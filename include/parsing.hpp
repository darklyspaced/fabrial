#include <cassert>
#include <cstdint>
#include <span>

uint16_t read_u16(std::span<const uint8_t> s, size_t begin);
uint32_t read_u32(std::span<const uint8_t> s, size_t begin);

class BufWriter {
  public:
    template <typename T> void write(T x) {
        size_t const width = sizeof(T);
        std::array<uint8_t, width> bytes{};

        for (size_t i{}; i < width; ++i) {
            bytes[width - i - 1] = (x >> (8 * i)) & 0xff;
        }

        buf.insert(buf.end(), bytes.begin(), bytes.end());
    }

    void write(std::span<const uint8_t> x);

    // can only be called on a rvalue once the writer has been 'consumed' since this function consumes the inner
    // object as well
    std::vector<uint8_t> finish() &&;

  private:
    std::vector<uint8_t> buf;
};
