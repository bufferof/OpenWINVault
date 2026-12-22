#include "chunk_container.hpp"
#include "binary_format.hpp"
#include <openwinvault/crypto/file_key.hpp>
#include <openwinvault/crypto/random.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace openwinvault::crypto::container
{
    namespace
    {
        constexpr auto record_overhead = Nonce{}.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES;
        constexpr std::uint64_t generation = 1;

        std::size_t records(std::uint64_t length)
        {
            const auto count = length / chunk_size + (length % chunk_size != 0);
            if (count > (std::numeric_limits<std::size_t>::max)() / 2)
            {
                throw std::runtime_error("File too large");
            }
            return static_cast<std::size_t>(count);
        }

        void read_exact(std::ifstream& input, std::span<unsigned char> bytes)
        {
            if (!input.read(reinterpret_cast<char*>(bytes.data()), bytes.size()))
            {
                throw std::runtime_error("Truncated file");
            }
        }

        // 파일 끝에 헤더를 두면 암호화 도중 원본을 다시 읽거나 헤더를 덮어쓸 필요가 없다.
        // 메모리에는 인증 경로용 해시만 보관하고 암호문은 한 청크씩 가져온다.
        class DiskSource final : public FileSource
        {
            std::ifstream& input_;
            std::streamoff start_;
            FileHeader header_{};
            std::uint64_t length_{};
            std::size_t count_{};
            std::vector<merkle::Hash> nodes_;

        public:
            explicit DiskSource(std::ifstream& input) : input_(input), start_(input.tellg())
            {
                input.seekg(0, std::ios::end);
                const std::streamoff end = input.tellg();
                if (start_ < 0 || end < start_ + static_cast<std::streamoff>(header_.size()))
                {
                    throw std::runtime_error("Missing file header");
                }
                const auto available = static_cast<std::uint64_t>(end - start_) - header_.size();
                input.seekg(-static_cast<std::streamoff>(header_.size()), std::ios::end);
                read_exact(input, header_);
                length_ = format::decode(std::span(header_).subspan<28, 8>());
                if (length_ > available)
                {
                    throw std::runtime_error("Invalid file length");
                }
                count_ = records(length_);
                const std::uint64_t expected_overhead =
                    std::uint64_t(count_) * record_overhead +
                    std::uint64_t(node_count()) * merkle::Hash{}.size();
                if (available - length_ != expected_overhead)
                {
                    throw std::runtime_error("Invalid container size");
                }
            }

            FileRevision revision() const
            {
                FileRevision revision{{}, generation};
                std::copy_n(header_.begin() + 4, revision.file_id.size(), revision.file_id.begin());
                return revision;
            }

            void load_tree()
            {
                input_.seekg(start_ +
                             static_cast<std::streamoff>(length_ + count_ * record_overhead));
                nodes_.resize(node_count());
                for (auto& node : nodes_)
                {
                    read_exact(input_, node);
                }
                input_.seekg(start_);
            }

            FileHeader read_header() const override
            {
                return header_;
            }

            std::size_t record_count() const override
            {
                return count_;
            }

            std::size_t node_count() const override
            {
                return merkle::stored_nodes(count_);
            }

            merkle::Hash read_node(std::size_t position) const override
            {
                return nodes_.at(position - 2);
            }

            EncryptedChunk read_record(std::size_t index) const override
            {
                if (index >= count_)
                {
                    throw std::invalid_argument("Invalid record index");
                }
                const auto offset = std::uint64_t(index) * chunk_size;
                const auto size = (std::min<std::uint64_t>)(chunk_size, length_ - offset);
                const auto position =
                    start_ + static_cast<std::streamoff>(offset + index * record_overhead);
                if (input_.tellg() != position)
                {
                    input_.seekg(position);
                }
                EncryptedChunk record;
                record.ciphertext.resize(static_cast<std::size_t>(size) +
                                         crypto_aead_xchacha20poly1305_ietf_ABYTES);
                read_exact(input_, record.nonce);
                read_exact(input_, record.ciphertext);
                return record;
            }
        };
    } // namespace

    void write(const std::filesystem::path& path, const MasterKey& master, const Sink& output)
    {
        std::ifstream input(path, std::ios::binary);
        if (!input)
        {
            throw std::runtime_error("Cannot open input");
        }
        const auto length = std::filesystem::file_size(path);
        const auto count = records(length);
        const FileRevision revision{make_file_id(), generation};
        const auto key = derive_file_key(master, revision.file_id);
        SecureBuffer<chunk_size> plaintext;
        std::vector<merkle::Hash> nodes(merkle::stored_nodes(count));
        merkle::Hash root{};
        auto remaining = length;
        for (std::size_t index = 0; index < count; ++index)
        {
            const auto size =
                static_cast<std::size_t>((std::min<std::uint64_t>)(remaining, chunk_size));
            std::span<unsigned char> bytes(plaintext.data(), size);
            read_exact(input, bytes);
            const auto record = encrypt_chunk(key, revision.file_id, index, bytes);
            output(record.nonce);
            output(record.ciphertext);
            const auto hash = merkle::leaf(index, record);
            if (count == 1)
            {
                root = hash;
            }
            else
            {
                nodes[count + index - 2] = hash;
            }
            remaining -= size;
        }
        if (count > 1)
        {
            root = finish_tree(count, nodes);
        }
        for (const auto& node : nodes)
        {
            output(node);
        }
        output(sign(key, revision, length, root));
    }

    void read(std::ifstream& input, const MasterKey& master, const Sink& output)
    {
        DiskSource source(input);
        // 헤더 MAC을 검증한 뒤에만 파일 크기에 비례하는 트리 메모리를 할당한다.
        const VerifiedFile file(master, source.revision(), source);
        source.load_tree();
        for (std::size_t index = 0; index < source.record_count(); ++index)
        {
            const auto chunk = file.read_chunk(index);
            output({chunk.bytes.data(), chunk.length});
        }
    }
} // namespace openwinvault::crypto::container
