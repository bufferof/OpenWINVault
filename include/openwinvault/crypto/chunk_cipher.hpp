#pragma once

#include <openwinvault/crypto/types.hpp>
#include <cstdint>
#include <span>
#include <vector>

namespace openwinvault::crypto
{
    inline constexpr std::size_t chunk_size = 64 * 1024;

    struct EncryptedChunk
    {
        Nonce nonce;
        std::vector<unsigned char> ciphertext; // 마지막 16바이트는 인증 태그
    };

    struct PlainChunk
    {
        SecureBuffer<chunk_size> bytes;
        std::size_t length = 0;
    };

    EncryptedChunk encrypt_chunk(const FileKey& key, const FileId& file_id,
                                 std::uint64_t chunk_index,
                                 std::span<const unsigned char> plaintext);

    PlainChunk decrypt_chunk(const FileKey& key, const FileId& file_id, std::uint64_t chunk_index,
                             const EncryptedChunk& chunk);
} // namespace openwinvault::crypto
