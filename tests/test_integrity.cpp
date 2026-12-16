#include "test_support.hpp"
#include <openwinvault/crypto/file_header.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/random.hpp>
#include <openwinvault/crypto/vault_config.hpp>
#include <algorithm>

namespace tests
{
    using namespace openwinvault::crypto;

    void test_integrity()
    {
        const auto master = generate_master_key();
        const FileRevision revision{make_file_id(), 42};
        const auto empty = seal_file(master, revision, {});
        require(VerifiedFile(master, revision, empty).size() == 0, "empty file");
        expect_rejection([&] { VerifiedFile invalid(generate_master_key(), revision, empty); },
                         "wrong key accepted for empty file");

        std::vector<unsigned char> data(2 * chunk_size + 1, 17);
        data.back() = 81;
        const auto sealed = seal_file(master, revision, data);
        const VerifiedFile verified(master, revision, sealed);
        require(verified.size() == data.size(), "wrong length");
        const auto tail = verified.read_chunk(2);
        require(tail.length == 1 && tail.bytes.data()[0] == 81, "incorrect last chunk");
        require(verified.read_chunk(0).length == chunk_size, "incorrect full chunk");

        auto reject_file = [&](const SealedFile& file, const char* message) {
            expect_rejection(
                [&] {
                    VerifiedFile invalid(master, revision, file);
                    invalid.verify_all();
                },
                message);
        };
        for (std::size_t offset = 0; offset < sealed.header.size(); ++offset)
        {
            auto changed = sealed;
            changed.header[offset] ^= 1;
            reject_file(changed, "modified header accepted");
        }
        auto changed = sealed;
        changed.chunks.pop_back();
        reject_file(changed, "missing chunk accepted");
        changed = sealed;
        changed.chunks.push_back(sealed.chunks.back());
        reject_file(changed, "extra chunk accepted");
        changed = sealed;
        std::swap(changed.chunks[0], changed.chunks[1]);
        reject_file(changed, "reordered chunks accepted");
        changed = sealed;
        changed.chunks.back().ciphertext.pop_back();
        reject_file(changed, "short record accepted");
        changed = sealed;
        changed.chunks.front().ciphertext.front() ^= 1;
        reject_file(changed, "modified payload accepted");
        const auto old = seal_file(master, {revision.file_id, 41}, data);
        reject_file(old, "old revision accepted");
        changed = sealed;
        changed.chunks[0] = old.chunks[0];
        reject_file(changed, "replayed chunk accepted");
    }

    void test_vault_config()
    {
        const auto master = generate_master_key();
        const auto config = make_vault_config("fixture", master);
        require(keys_equal(master, unlock_vault("fixture", config)), "vault roundtrip");
        expect_rejection([&] { unlock_vault("wrong", config); }, "wrong password accepted");
        expect_rejection([&] { unlock_vault("fixture", std::span(config).first(111)); },
                         "short config accepted");
        for (auto offset : {0, 3, 4, 8, 16, 24, 40, 64, 111})
        {
            auto modified = config;
            modified[offset] ^= 1;
            expect_rejection([&] { unlock_vault("fixture", modified); }, "changed config accepted");
        }
    }
} // namespace tests
