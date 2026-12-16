#include <openwinvault/crypto/chunk_cipher.hpp>
#include <openwinvault/crypto/random.hpp>
#include <algorithm>
#include <stdexcept>

namespace openwinvault::crypto
{
    namespace
    {
        constexpr auto tag_size = crypto_aead_xchacha20poly1305_ietf_ABYTES;
        constexpr std::size_t file_id_offset = 4;
        constexpr std::size_t index_offset = file_id_offset + FileId{}.size();
        constexpr std::size_t length_offset = index_offset + sizeof(std::uint64_t);
        using ChunkAad = std::array<unsigned char, length_offset + sizeof(std::uint32_t)>;

        // 호스트의 바이트 순서와 무관하게 같은 인증 데이터를 만든다.
        template <class UInt>
        void write_little_endian(ChunkAad& aad, std::size_t offset, UInt value)
        {
            for (std::size_t byte = 0; byte < sizeof(UInt); ++byte)
            {
                aad[offset + byte] = static_cast<unsigned char>(value >> (8 * byte));
            }
        }

        // v1 레이아웃은 OWC, 버전, 파일 ID, 청크 번호, 평문 길이 순서다.
        ChunkAad make_chunk_aad(const FileId& file_id, std::uint64_t chunk_index,
                                std::uint32_t plaintext_length)
        {
            ChunkAad aad{'O', 'W', 'C', 1};
            std::copy(file_id.begin(), file_id.end(), aad.begin() + file_id_offset);
            write_little_endian(aad, index_offset, chunk_index);
            write_little_endian(aad, length_offset, plaintext_length);
            return aad;
        }
    } // namespace

    EncryptedChunk encrypt_chunk(const FileKey& key, const FileId& file_id,
                                 std::uint64_t chunk_index,
                                 std::span<const unsigned char> plaintext)
    {
        if (!key.data() || plaintext.size() > chunk_size)
        {
            throw std::invalid_argument("Invalid key or chunk size");
        }

        const auto aad =
            make_chunk_aad(file_id, chunk_index, static_cast<std::uint32_t>(plaintext.size()));
        EncryptedChunk result{make_nonce(), {}};
        result.ciphertext.resize(plaintext.size() + tag_size);

        if (crypto_aead_xchacha20poly1305_ietf_encrypt(result.ciphertext.data(),
                                                       nullptr,
                                                       plaintext.data(),
                                                       plaintext.size(),
                                                       aad.data(),
                                                       aad.size(),
                                                       nullptr,
                                                       result.nonce.data(),
                                                       key.data()) != 0)
        {
            throw std::runtime_error("Chunk encryption failed");
        }

        return result;
    }

    PlainChunk decrypt_chunk(const FileKey& key, const FileId& file_id, std::uint64_t chunk_index,
                             const EncryptedChunk& chunk)
    {
        const auto ciphertext_size = chunk.ciphertext.size();
        if (!key.data() || ciphertext_size < tag_size || ciphertext_size > chunk_size + tag_size)
        {
            throw std::invalid_argument("Invalid key or encrypted chunk size");
        }

        const auto aad = make_chunk_aad(
            file_id, chunk_index, static_cast<std::uint32_t>(ciphertext_size - tag_size));
        PlainChunk result;

        if (crypto_aead_xchacha20poly1305_ietf_decrypt(result.bytes.data(),
                                                       nullptr,
                                                       nullptr,
                                                       chunk.ciphertext.data(),
                                                       ciphertext_size,
                                                       aad.data(),
                                                       aad.size(),
                                                       chunk.nonce.data(),
                                                       key.data()) != 0)
        {
            throw std::runtime_error("Chunk authentication failed");
        }
        result.length = ciphertext_size - tag_size;

        return result;
    }
} // namespace openwinvault::crypto
