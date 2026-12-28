#include "utf8.h"
#include "walnut.h"
#include <cassert>
#include <initializer_list>
#include <cstring>

int main() {
    for (const char *marker : {"<|", "<think>", "</think>", "<tool_call>",
                               "</tool_call>", "<tool_response>", "</tool_response>"}) {
        WalnutText plain;
        plain.commit("ordinary visible answer", 23);
        assert(plain.allows(" more text", 10));
        std::string embedded("plain\0", 6);
        embedded += marker;
        assert(!plain.allows(embedded.data(), embedded.size()));
        for (size_t split = 0; split < strlen(marker); ++split) {
            WalnutText text;
            text.commit("ordinary visible answer", 23);
            assert(text.allows(marker, split));
            text.commit(marker, split);
            assert(!text.allows(marker + split, strlen(marker) - split));
            assert(text.allows("ok", 2));
        }
    }
    for (const auto *p : {"\x80", "\xc0\x81", "\xc1\xaf", "\xc2\x20",
                         "\xe0\x9f\xbf", "\xed\xa0\x80", "\xf0\x8f\xbf\xbf",
                         "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff"}) {
        for (size_t split = 0; split <= strlen(p); ++split) {
            Utf8Prefix s;
            assert(!s.append(p, split, 4) || !s.append(p+split, strlen(p)-split, 4));
        }
    }
    Utf8Prefix pending;
    assert(pending.append("a\xf0", 2, 3));
    assert(pending.left == 3);
    assert(!Utf8Prefix().append("a\xf0", 2, 2));
    assert(!Utf8Prefix().append("\xc2", 1, 0));
    assert(pending.append("\x90", 1, 2));
    assert(pending.append("\x80", 1, 1));
    assert(pending.append("\x80z", 2, 0));
    assert(!pending.left);

    // Every Unicode scalar, including NUL and noncharacters, split after every byte.
    for (uint32_t c = 0; c <= 0x10ffff; ++c) {
        if (c >= 0xd800 && c <= 0xdfff) continue;
        int n = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
        char p[4];
        auto x = c;
        for (int i = n-1; i > 0; --i) {
            p[i] = char(0x80 | (x & 63));
            x >>= 6;
        }
        p[0] = char(x | (n==1 ? 0 : n==2 ? 0xc0 : n==3 ? 0xe0 : 0xf0));
        Utf8Prefix s;
        for (int i = 0; i < n; ++i)
            assert(s.append(p+i, 1, n-i-1) && s.left == n-i-1);
    }
}
