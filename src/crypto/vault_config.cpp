#include <openwinvault/crypto/vault_config.hpp>
#include <openwinvault/crypto/kdf.hpp>
#include <openwinvault/crypto/random.hpp>
#include "binary_format.hpp"
#include <algorithm>
#include <stdexcept>

namespace openwinvault::crypto
{
    namespace
    {
        constexpr std::size_t salt_offset = 24;
        constexpr std::size_t nonce_offset = salt_offset + Salt{}.size();
        constexpr std::size_t wrapped_offset = nonce_offset + Nonce{}.size();
        static_assert(wrapped_offset + WrappedKey{}.size() == VaultConfig{}.size());

        auto policy()
        {
            static_assert(crypto_pwhash_OPSLIMIT_MODERATE == 3);
            static_assert(crypto_pwhash_MEMLIMIT_MODERATE == 256ULL * 1024 * 1024);
            std::array<unsigned char, salt_offset> prefix{'O', 'W', 'V', 1};
            auto fields = std::span(prefix);
            format::encode(fields.subspan<4, 4>(), crypto_pwhash_ALG_ARGON2ID13);
            format::encode(fields.subspan<8, 8>(), crypto_pwhash_OPSLIMIT_MODERATE);
            format::encode(fields.subspan<16, 8>(), crypto_pwhash_MEMLIMIT_MODERATE);
            return prefix;
        }
    } // namespace

    VaultConfig make_vault_config(std::string_view password, const MasterKey& master)
    {
        if (password.empty() || !master.data())
        {
            throw std::invalid_argument("Empty password or master key");
        }
        Salt salt{};
        make_salt(salt);
        const auto nonce = make_nonce();
        const auto prefix = policy();
        VaultConfig config{};
        std::copy(prefix.begin(), prefix.end(), config.begin());
        std::copy(salt.begin(), salt.end(), config.begin() + salt_offset);
        std::copy(nonce.begin(), nonce.end(), config.begin() + nonce_offset);

        const auto kek = generate_key(password, salt);
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(config.data() + wrapped_offset,
                                                       nullptr,
                                                       master.data(),
                                                       master.size(),
                                                       config.data(),
                                                       wrapped_offset,
                                                       nullptr,
                                                       nonce.data(),
                                                       kek.data()) != 0)
        {
            throw std::runtime_error("Vault key wrapping failed");
        }
        return config;
    }

    MasterKey unlock_vault(std::string_view password, format::Bytes config)
    {
        const auto prefix = policy();
        if (password.empty() || config.size() != VaultConfig{}.size() ||
            !std::equal(prefix.begin(), prefix.end(), config.begin()))
        {
            throw std::invalid_argument("Unsupported vault configuration");
        }
        Salt salt{};
        std::copy_n(config.begin() + salt_offset, salt.size(), salt.begin());
        const auto kek = generate_key(password, salt);
        MasterKey master;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(master.data(),
                                                       nullptr,
                                                       nullptr,
                                                       config.data() + wrapped_offset,
                                                       WrappedKey{}.size(),
                                                       config.data(),
                                                       wrapped_offset,
                                                       config.data() + nonce_offset,
                                                       kek.data()) != 0)
        {
            throw std::runtime_error("Invalid password or damaged vault configuration");
        }
        return master;
    }
} // namespace openwinvault::crypto
