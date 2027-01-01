#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <random>

namespace property {

inline const uint32_t seed = [] {
    const char* value = std::getenv("CODEX_PROPERTY_SEED");
    return value ? static_cast<uint32_t>(std::strtoul(value, nullptr, 0)) : 0xC0DE210u;
}();
inline std::mt19937 rng(seed);
inline size_t trial = 0;

inline uint32_t Pick(uint32_t exclusive) { return rng() % exclusive; }

[[noreturn]] inline void Fail(const char* expression, const char* file, int line) {
    std::fprintf(stderr, "%s:%d seed=%u trial=%zu: %s\n", file, line, seed, trial, expression);
    std::exit(EXIT_FAILURE);
}

} // namespace property

#define CHECK(expr) do { if (!(expr)) property::Fail(#expr, __FILE__, __LINE__); } while (false)
