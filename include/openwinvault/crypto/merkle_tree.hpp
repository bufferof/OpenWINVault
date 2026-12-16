#pragma once
#include <openwinvault/crypto/chunk_cipher.hpp>

namespace openwinvault::crypto::merkle
{
    using Hash = std::array<unsigned char, 32>;

    struct Node
    {
        std::size_t position;
        Hash hash;
    };

    // 1부터 시작하는 이진 힙. N개의 리프는 [N, 2N)에 연속 배치한다.
    // 루트는 인증된 헤더에만 저장하므로 별도 노드 배열은 위치 2부터 시작한다.
    std::size_t stored_nodes(std::size_t count);
    Hash leaf(std::uint64_t index, const EncryptedChunk& chunk);
    Hash parent(const Hash& left, const Hash& right);
    Hash build(std::span<const EncryptedChunk> chunks, std::vector<Hash>& nodes);
} // namespace openwinvault::crypto::merkle
