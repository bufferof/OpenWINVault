#include "test_support.hpp"
#include <openwinvault/crypto/file_header.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/random.hpp>
#include <algorithm>
#include <bit>
#include <limits>

namespace tests
{
    using namespace openwinvault::crypto;

    namespace
    {
        struct CountingFile : SealedFile
        {
            mutable std::size_t record_reads = 0;
            mutable std::size_t node_reads = 0;

            EncryptedChunk read_record(std::size_t index) const override
            {
                ++record_reads;
                return SealedFile::read_record(index);
            }

            merkle::Hash read_node(std::size_t position) const override
            {
                ++node_reads;
                return SealedFile::read_node(position);
            }
        };
    } // namespace

    void test_merkle_tree()
    {
        const auto master = generate_master_key();
        const FileRevision revision{make_file_id(), 7};
        const FileRevision next{revision.file_id, 8};
        constexpr std::array<unsigned char, 1> patch{99};
        for (std::size_t count : {1, 2, 3, 5, 16, 17, 257})
        {
            std::vector<unsigned char> data((count - 1) * chunk_size + 3, 42);
            CountingFile file;
            static_cast<SealedFile&>(file) = seal_file(master, revision, data);
            const VerifiedFile view(master, revision, file);
            require(file.record_reads == 0 && file.node_reads == 0, "open scanned payload");
            const auto index = count / 2;
            const auto old = file.chunks[index];
            const auto depth = std::bit_width(count + index) - 1;
            auto change = view.prepare_write(index, 1, patch);
            require(file.record_reads == 1 && file.node_reads == depth,
                    "update scanned unrelated records");
            require(change.path.size() == depth, "wrong number of hashes written");
            auto stale = view.prepare_write(index, 0, patch);
            file.commit(std::move(change));
            expect_rejection([&] { file.commit(std::move(stale)); }, "stale commit accepted");
            require(file.chunks[index].nonce != old.nonce, "nonce reused");

            const VerifiedFile updated(master, next, file);
            const auto result = updated.read_chunk(index);
            require(result.bytes.data()[0] == 42 && result.bytes.data()[1] == 99 &&
                        result.bytes.data()[2] == 42,
                    "partial write damaged adjacent bytes");
            updated.verify_all();
            std::vector<merkle::Hash> rebuilt;
            const auto root = merkle::build(file.chunks, rebuilt);
            require(rebuilt == file.nodes &&
                        std::equal(root.begin(), root.end(), file.header.begin() + 48),
                    "incremental tree differs from full rebuild");
            expect_rejection([&] { updated.prepare_write(count - 1, 3, patch); },
                             "out-of-range write accepted");
            if (count > 1)
            {
                auto& sibling = file.nodes.at(((count + index) ^ 1) - 2);
                sibling[0] ^= 1;
                expect_rejection([&] { updated.read_chunk(index); }, "bad sibling accepted");
                expect_rejection([&] { updated.prepare_write(index, 1, patch); },
                                 "bad proof re-signed");
                sibling[0] ^= 1;
            }
            file.chunks[index] = old;
            expect_rejection([&] { updated.read_chunk(index); }, "old chunk accepted");
        }
        const FileRevision last{revision.file_id, (std::numeric_limits<std::uint64_t>::max)()};
        const auto file = seal_file(master, last, patch);
        const VerifiedFile exhausted(master, last, file);
        expect_rejection([&] { exhausted.prepare_write(0, 0, patch); }, "generation wrapped");
    }
} // namespace tests
