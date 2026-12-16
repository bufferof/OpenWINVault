#include "test_support.hpp"
#include <openwinvault/crypto/file_key.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/random.hpp>
#include <openwinvault/crypto/chunk_cipher.hpp>

namespace tests
{
    void test_chunk_cipher()
    {
        using namespace openwinvault::crypto;
        constexpr std::uint64_t chunk_index = 7;
        constexpr std::uint64_t different_high_bits = chunk_index + (1ULL << 40);
        const auto master_key = generate_master_key();
        const auto file_id = make_file_id();
        const auto other_id = make_file_id();
        const auto file_key = derive_file_key(master_key, file_id);
        const auto wrong_key = derive_file_key(master_key, other_id);

        const std::vector<unsigned char> data(chunk_size + 1, 42);
        expect_rejection([&] { encrypt_chunk(file_key, file_id, 0, data); },
                         "oversized chunk accepted");

        constexpr std::array<std::size_t, 4> lengths{0, 1, chunk_size - 1, chunk_size};
        for (auto length : lengths)
        {
            const auto input = std::span(data).first(length);
            auto encrypted = encrypt_chunk(file_key, file_id, chunk_index, input);
            const auto plaintext = decrypt_chunk(file_key, file_id, chunk_index, encrypted);
            require(plaintext.length == length, "incorrect plaintext length");
            require(sodium_memcmp(plaintext.bytes.data(), data.data(), length) == 0,
                    "chunk roundtrip");
            const auto rewritten = encrypt_chunk(file_key, file_id, chunk_index, input);
            require(encrypted.nonce != rewritten.nonce, "nonce reuse");

            expect_rejection(
                [&] { decrypt_chunk(file_key, file_id, different_high_bits, encrypted); },
                "wrong chunk index accepted");
            expect_rejection([&] { decrypt_chunk(file_key, other_id, chunk_index, encrypted); },
                             "wrong file ID accepted");
            expect_rejection([&] { decrypt_chunk(wrong_key, file_id, chunk_index, encrypted); },
                             "wrong file key accepted");

            auto reject_modified = [&](const EncryptedChunk& modified, const char* message) {
                expect_rejection([&] { decrypt_chunk(file_key, file_id, chunk_index, modified); },
                                 message);
            };
            auto modified = encrypted;
            modified.nonce.front() ^= 1;
            reject_modified(modified, "modified nonce accepted");

            modified = encrypted;
            modified.ciphertext.back() ^= 1;
            reject_modified(modified, "modified tag accepted");

            encrypted.ciphertext.pop_back();
            reject_modified(encrypted, "truncated chunk accepted");
        }
    }
} // namespace tests
