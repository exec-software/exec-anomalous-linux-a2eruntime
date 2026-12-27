// Copyright (C) 2008 - 2026 Execute Software. All rights reserved.
// SPDX-License-Identifier: MIT
// A single bounded request to the exact SDK matcher used by the Linux VM.
#include "pattern_engine.hpp"
#include <array>
#include <cstdint>
#include <cstdio>

int main() try {
    // The A2E x86-64 channel uses little-endian signed words.
    std::int64_t header[4];
    std::array<char, 1024> bytes{};
    if (std::fread(header, sizeof header, 1, stdin) != 1) return 2;
    const auto [pattern, input, start, full] = header;
    if (pattern < 0 || input < 0 || pattern > 1024 || input > 1024 - pattern ||
        (full != 0 && full != 1)) return 2;
    const auto length = static_cast<std::size_t>(pattern + input);
    if (std::fread(bytes.data(), 1, length, stdin) != length ||
        std::fgetc(stdin) != EOF || std::ferror(stdin)) return 2;
    const std::string_view data(bytes.data(), length);
    const auto result = ny::patterns::search(data.substr(0, pattern), data.substr(pattern), start, full);
    std::array<std::int64_t, 128> words{};
    if (1 + 2 * result.spans.size() > words.size()) return 3;
    words[0] = static_cast<std::int64_t>(result.code);
    std::size_t used = 1;
    for (const auto &[begin, count] : result.spans) {
        words[used++] = begin;
        words[used++] = count;
    }
    return std::fwrite(words.data(), sizeof words[0], used, stdout) == used && !std::fflush(stdout) ? 0 : 1;
} catch (...) {
    return 1;
}
