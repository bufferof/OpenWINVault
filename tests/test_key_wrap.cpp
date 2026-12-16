#include "test_support.hpp"
#include <openwinvault/crypto/kdf.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/key_wrap.hpp>
#include <openwinvault/crypto/random.hpp>

namespace tests
{
    void test_key_wrap()
    {
        Salt salt{};
        make_salt(salt);
        require(salt != Salt{}, "salt generation");

        const auto kek = generate_key("test", salt);
        const auto master_key = generate_master_key();
        Nonce nonce{};
        auto wrapped = wrap_key(master_key, kek, nonce);

        const auto recovered_kek = generate_key("test", salt);
        const auto recovered_key = unwrap_key(wrapped, recovered_kek, nonce);
        require(keys_equal(master_key, recovered_key), "key roundtrip");

        const Key wrong_kek;
        expect_rejection([&] { unwrap_key(wrapped, wrong_kek, nonce); }, "wrong KEK accepted");
        wrapped.back() ^= 1;
        expect_rejection([&] { unwrap_key(wrapped, kek, nonce); }, "modified wrapped key accepted");
    }
} // namespace tests
