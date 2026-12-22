#include <openwinvault/crypto/merkle_tree.hpp>
#include "binary_format.hpp"
#include "chunk_container.hpp"
#include <limits>
#include <stdexcept>

namespace openwinvault::crypto::merkle
{
    namespace
    {
        Hash digest(unsigned char prefix, format::Bytes first, format::Bytes second,
                    format::Bytes third = {})
        {
            crypto_generichash_state state{};
            Hash result{};
            if (crypto_generichash_init(&state, nullptr, 0, result.size()) != 0 ||
                crypto_generichash_update(&state, &prefix, 1) != 0 ||
                crypto_generichash_update(&state, first.data(), first.size()) != 0 ||
                crypto_generichash_update(&state, second.data(), second.size()) != 0 ||
                (!third.empty() &&
                 crypto_generichash_update(&state, third.data(), third.size()) != 0) ||
                crypto_generichash_final(&state, result.data(), result.size()) != 0)
            {
                throw std::runtime_error("Merkle hash failed");
            }
            return result;
        }
    } // namespace

    std::size_t stored_nodes(std::size_t count)
    {
        if (count > (std::numeric_limits<std::size_t>::max)() / 2)
        {
            throw std::invalid_argument("Merkle tree too large");
        }
        return count ? 2 * (count - 1) : 0;
    }

    Hash leaf(std::uint64_t index, const EncryptedChunk& chunk)
    {
        std::array<unsigned char, 8> encoded{};
        format::encode(std::span(encoded), index);
        return digest(0, encoded, chunk.nonce, chunk.ciphertext);
    }

    Hash parent(const Hash& left, const Hash& right)
    {
        return digest(1, left, right);
    }

    Hash build(std::span<const EncryptedChunk> chunks, std::vector<Hash>& nodes)
    {
        const auto count = chunks.size();
        nodes.resize(stored_nodes(count));
        if (count == 0)
        {
            return {};
        }
        if (count == 1)
        {
            return leaf(0, chunks.front());
        }

        for (std::size_t index = 0; index < count; ++index)
        {
            nodes[count + index - 2] = leaf(index, chunks[index]);
        }
        return container::finish_tree(count, nodes);
    }
} // namespace openwinvault::crypto::merkle

namespace openwinvault::crypto::container
{
    merkle::Hash finish_tree(std::size_t count, std::vector<merkle::Hash>& nodes)
    {
        if (count < 2 || nodes.size() != merkle::stored_nodes(count))
        {
            throw std::invalid_argument("Invalid Merkle tree size");
        }
        for (auto position = count - 1; position > 1; --position)
        {
            nodes[position - 2] = merkle::parent(nodes[2 * position - 2], nodes[2 * position - 1]);
        }
        return merkle::parent(nodes[0], nodes[1]);
    }
} // namespace openwinvault::crypto::container
