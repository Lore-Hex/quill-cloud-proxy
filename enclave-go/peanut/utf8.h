#pragma once
#include <cstddef>
#include <cstdint>

// Copy the prefix for candidate evaluation. Commit it only for the sampled
// token. A piece may start or end midway through a Unicode scalar.
struct Utf8Prefix {
    uint8_t left = 0, low = 0x80, high = 0xbf;

    bool append(const char *piece, size_t length, uint32_t tokens_left) {
        for (size_t i = 0; i < length; ++i) {
            auto b = static_cast<uint8_t>(piece[i]);
            if (left) {
                if (b < low || b > high) return false;
                --left;
                low = 0x80;
                high = 0xbf;
            } else if (b >= 0x80) {
                if (b < 0xc2 || b > 0xf4) return false;
                left = b < 0xe0 ? 1 : b < 0xf0 ? 2 : 3;
                // Reject overlong encodings, surrogates and values past U+10FFFF.
                if (b == 0xe0) low = 0xa0;
                if (b == 0xed) high = 0x9f;
                if (b == 0xf0) low = 0x90;
                if (b == 0xf4) high = 0x8f;
            }
        }
        // Reserve up to one token per missing byte. Never truncate a scalar.
        return left <= tokens_left;
    }
};
