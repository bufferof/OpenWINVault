#include "test_support.hpp"
#include <openwinvault/crypto/file_key.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/random.hpp>
#include <utility>

namespace tests
{
    void test_file_key()
    {
        auto original = generate_master_key();
        const auto master_key = std::move(original);
        const auto file_id = make_file_id();
        expect_rejection([&] { derive_file_key(original, file_id); },
                         "moved-from master key accepted");

        const auto file_key = derive_file_key(master_key, file_id);
        require(keys_equal(file_key, derive_file_key(master_key, file_id)), "unstable file key");
        require(!keys_equal(file_key, derive_file_key(master_key, make_file_id())),
                "file keys not separated");
    }
} // namespace tests
