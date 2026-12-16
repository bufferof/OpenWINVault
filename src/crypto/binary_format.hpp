#pragma once
#include <cstdint>
#include <span>
#include <ranges>

namespace openwinvault::crypto::format
{
    using Bytes = std::span<const unsigned char>;

    // 고정 길이 필드만 받아 구조체 패딩과 호스트 바이트 순서에 의존하지 않는다.
    template <std::size_t Width>
    void encode(std::span<unsigned char, Width> field, std::uint64_t value)
    {
        static_assert(Width <= sizeof(value));
        for (auto& byte : field)
        {
            byte = static_cast<unsigned char>(value);
            value >>= 8;
        }
    }

    inline std::uint64_t decode(Bytes field)
    {
        std::uint64_t value = 0;
        for (auto byte : field | std::views::reverse)
        {
            value = (value << 8) | byte;
        }
        return value;
    }
} // namespace openwinvault::crypto::format
