#pragma once

#include <openwinvault/crypto/types.hpp>
#include <filesystem>
#include <cstddef>

namespace openwinvault::crypto
{
    class SecretStream
    {
    public:
        static constexpr std::size_t KEY_SIZE = 32;
        static constexpr std::size_t CHUNK_SIZE = 64 * 1024;

        using Key = SecureBuffer<KEY_SIZE>;

        static void encrypt_file(const std::filesystem::path& input,
                                 const std::filesystem::path& output, const Key& key);

        static void decrypt_file(const std::filesystem::path& input,
                                 const std::filesystem::path& output, const Key& key);
    };
} // namespace openwinvault::crypto