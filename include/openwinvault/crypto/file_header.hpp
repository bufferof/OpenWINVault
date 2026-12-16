#pragma once
#include <openwinvault/crypto/merkle_tree.hpp>

namespace openwinvault::crypto
{
    struct FileRevision
    {
        FileId file_id;
        std::uint64_t generation;
    };

    // v2: 기존 메타데이터 48바이트 + Merkle 루트 32바이트 + 헤더 MAC 32바이트.
    using FileHeader = std::array<unsigned char, 112>;

    // 저장 계층은 필요한 레코드만 읽고, 변경분은 이전 헤더 확인 후 한 번에 커밋한다.
    struct ChunkUpdate
    {
        FileHeader previous;
        FileHeader next;
        std::size_t index;
        EncryptedChunk replacement;
        std::vector<merkle::Node> path;
    };

    struct FileSource
    {
        virtual ~FileSource() = default;
        virtual FileHeader read_header() const = 0;
        virtual std::size_t record_count() const = 0;
        virtual std::size_t node_count() const = 0;
        virtual EncryptedChunk read_record(std::size_t index) const = 0;
        virtual merkle::Hash read_node(std::size_t position) const = 0;
    };

    struct SealedFile : FileSource
    {
        FileHeader header{};
        std::vector<EncryptedChunk> chunks;
        std::vector<merkle::Hash> nodes;

        FileHeader read_header() const override
        {
            return header;
        }

        std::size_t record_count() const override
        {
            return chunks.size();
        }

        std::size_t node_count() const override
        {
            return nodes.size();
        }

        EncryptedChunk read_record(std::size_t index) const override
        {
            return chunks.at(index);
        }

        merkle::Hash read_node(std::size_t position) const override
        {
            return nodes.at(position - 2);
        }

        void commit(ChunkUpdate update);
    };

    SealedFile seal_file(const MasterKey& master, const FileRevision& revision,
                         std::span<const unsigned char> plaintext);

    // 원본은 이 뷰보다 오래 살아야 한다. 커밋 후 새 세대로 다시 열어야 한다.
    class VerifiedFile
    {
    public:
        VerifiedFile(const MasterKey& master, const FileRevision& expected, const FileSource& file);
        VerifiedFile(const MasterKey&, const FileRevision&, const FileSource&&) = delete;
        PlainChunk read_chunk(std::size_t index) const;
        void verify_all() const;
        ChunkUpdate prepare_write(std::size_t index, std::size_t offset,
                                  std::span<const unsigned char> bytes) const;

        std::uint64_t size() const noexcept
        {
            return length_;
        }

    private:
        PlainChunk verify_path(std::size_t index, std::vector<merkle::Hash>& siblings) const;
        FileKey key_;
        FileRevision revision_;
        const FileSource& source_;
        FileHeader header_;
        std::uint64_t length_;
        std::size_t count_;
    };
} // namespace openwinvault::crypto
