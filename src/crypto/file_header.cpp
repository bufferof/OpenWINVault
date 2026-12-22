#include <openwinvault/crypto/file_header.hpp>
#include <openwinvault/crypto/file_key.hpp>
#include "binary_format.hpp"
#include "chunk_container.hpp"
#include <algorithm>
#include <limits>
#include <utility>
#include <stdexcept>

namespace openwinvault::crypto
{
    namespace
    {
        constexpr std::array<unsigned char, 4> signature{'O', 'W', 'F', 2};
        constexpr std::size_t metadata_size = 48;
        constexpr std::size_t tag_offset = metadata_size + merkle::Hash{}.size();

        std::uint64_t chunk_count(std::uint64_t length)
        {
            return length / chunk_size + (length % chunk_size != 0);
        }

        FileHeader encode_header(const FileRevision& revision, std::uint64_t length)
        {
            FileHeader header{};
            auto bytes = std::span(header);
            std::copy(signature.begin(), signature.end(), header.begin());
            std::copy(revision.file_id.begin(), revision.file_id.end(), header.begin() + 4);
            format::encode(bytes.subspan<20, 8>(), revision.generation);
            format::encode(bytes.subspan<28, 8>(), length);
            format::encode(bytes.subspan<36, 4>(), chunk_size);
            format::encode(bytes.subspan<40, 8>(), chunk_count(length));
            return header;
        }

        void sign_header(const FileKey& key, FileHeader& header)
        {
            constexpr unsigned char domain[] = "OpenWINVault/header-mac/v2";
            Key mac_key;
            if (crypto_generichash(mac_key.data(),
                                   mac_key.size(),
                                   domain,
                                   sizeof(domain) - 1,
                                   key.data(),
                                   key.size()) != 0 ||
                crypto_generichash(header.data() + tag_offset,
                                   header.size() - tag_offset,
                                   header.data(),
                                   tag_offset,
                                   mac_key.data(),
                                   mac_key.size()) != 0)
            {
                throw std::runtime_error("Header MAC failed");
            }
        }

        merkle::Hash ascend(std::size_t position, const merkle::Hash& current,
                            const merkle::Hash& sibling)
        {
            return position % 2 == 0 ? merkle::parent(current, sibling)
                                     : merkle::parent(sibling, current);
        }
    } // namespace

    FileHeader container::sign(const FileKey& key, const FileRevision& revision,
                               std::uint64_t length, const merkle::Hash& root)
    {
        auto header = encode_header(revision, length);
        std::copy(root.begin(), root.end(), header.begin() + metadata_size);
        sign_header(key, header);
        return header;
    }

    SealedFile seal_file(const MasterKey& master, const FileRevision& revision,
                         format::Bytes plaintext)
    {
        const auto key = derive_file_key(master, revision.file_id);
        const auto length = plaintext.size();
        SealedFile file;
        while (!plaintext.empty())
        {
            const auto count = (std::min)(chunk_size, plaintext.size());
            file.chunks.push_back(
                encrypt_chunk(key, revision.file_id, file.chunks.size(), plaintext.first(count)));
            plaintext = plaintext.subspan(count);
        }
        const auto root = merkle::build(file.chunks, file.nodes);
        file.header = container::sign(key, revision, length, root);
        return file;
    }

    VerifiedFile::VerifiedFile(const MasterKey& master, const FileRevision& expected,
                               const FileSource& file)
        : key_(derive_file_key(master, expected.file_id)), revision_(expected), source_(file),
          header_(file.read_header()), length_(format::decode(std::span(header_).subspan<28, 8>())),
          count_(file.record_count())
    {
        merkle::Hash root{};
        std::copy_n(header_.begin() + metadata_size, root.size(), root.begin());
        const auto canonical = container::sign(key_, expected, length_, root);
        if (sodium_memcmp(canonical.data(), header_.data(), header_.size()) != 0 ||
            count_ != chunk_count(length_) || file.node_count() != merkle::stored_nodes(count_))
        {
            throw std::runtime_error("Invalid header, revision or tree size");
        }
    }

    PlainChunk VerifiedFile::read_chunk(std::size_t index) const
    {
        std::vector<merkle::Hash> siblings;
        return verify_path(index, siblings);
    }

    PlainChunk VerifiedFile::verify_path(std::size_t index,
                                         std::vector<merkle::Hash>& siblings) const
    {
        if (index >= count_)
        {
            throw std::invalid_argument("Chunk index out of bounds");
        }
        const auto chunk = source_.read_record(index);
        const auto remaining = length_ - static_cast<std::uint64_t>(index) * chunk_size;
        const auto payload = (std::min<std::uint64_t>)(remaining, chunk_size);
        if (chunk.ciphertext.size() != payload + crypto_aead_xchacha20poly1305_ietf_ABYTES)
        {
            throw std::runtime_error("Invalid chunk length");
        }
        auto hash = merkle::leaf(index, chunk);
        for (auto position = count_ + index; position > 1; position /= 2)
        {
            siblings.push_back(source_.read_node(position ^ 1));
            hash = ascend(position, hash, siblings.back());
        }
        if (sodium_memcmp(hash.data(), header_.data() + metadata_size, hash.size()) != 0)
        {
            throw std::runtime_error("Invalid Merkle proof");
        }
        return decrypt_chunk(key_, revision_.file_id, index, chunk);
    }

    void VerifiedFile::verify_all() const
    {
        for (std::size_t index = 0; index < count_; ++index)
        {
            read_chunk(index);
        }
    }

    ChunkUpdate VerifiedFile::prepare_write(std::size_t index, std::size_t offset,
                                            format::Bytes bytes) const
    {
        if (revision_.generation == (std::numeric_limits<std::uint64_t>::max)())
        {
            throw std::invalid_argument("File generation exhausted");
        }

        std::vector<merkle::Hash> siblings;
        auto plaintext = verify_path(index, siblings);
        if (bytes.empty() || offset > plaintext.length || bytes.size() > plaintext.length - offset)
        {
            throw std::invalid_argument("Write must fit inside one existing chunk");
        }
        std::copy(bytes.begin(), bytes.end(), plaintext.bytes.data() + offset);
        auto replacement = encrypt_chunk(key_,
                                         revision_.file_id,
                                         index,
                                         format::Bytes(plaintext.bytes.data(), plaintext.length));

        auto hash = merkle::leaf(index, replacement);
        auto position = count_ + index;
        std::vector<merkle::Node> path;
        path.reserve(siblings.size());
        for (const auto& sibling : siblings)
        {
            path.push_back({position, hash});
            hash = ascend(position, hash, sibling);
            position /= 2;
        }
        auto next = revision_;
        ++next.generation;
        return {header_,
                container::sign(key_, next, length_, hash),
                index,
                std::move(replacement),
                std::move(path)};
    }

    void SealedFile::commit(ChunkUpdate update)
    {
        if (header != update.previous || update.index >= chunks.size() ||
            nodes.size() != merkle::stored_nodes(chunks.size()))
        {
            throw std::runtime_error("Stale update or inconsistent storage");
        }
        auto expected = chunks.size() + update.index;
        for (const auto& node : update.path)
        {
            if (expected <= 1 || node.position != expected)
            {
                throw std::invalid_argument("Invalid update path");
            }
            expected /= 2;
        }
        if (expected != 1)
        {
            throw std::invalid_argument("Incomplete update path");
        }

        chunks[update.index] = std::move(update.replacement);
        for (const auto& node : update.path)
        {
            nodes[node.position - 2] = node.hash;
        }
        header = update.next;
    }
} // namespace openwinvault::crypto
