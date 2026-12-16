#include <openwinvault/crypto/key_wrap.hpp>
#include <openwinvault/crypto/random.hpp>

#include <stdexcept>

WrappedKey wrap_key(const Key& masterKey, const Key& kek, Nonce& nonce)
{
    WrappedKey wrappedKey{};

    if (!masterKey.data() || !kek.data())
    {
        throw std::invalid_argument("Empty key");
    }
    nonce = make_nonce();

    if (crypto_aead_xchacha20poly1305_ietf_encrypt(wrappedKey.data(),
                                                   nullptr,
                                                   masterKey.data(),
                                                   masterKey.size(),
                                                   nullptr,
                                                   0,
                                                   nullptr,
                                                   nonce.data(),
                                                   kek.data()) != 0)
    {
        throw std::runtime_error("Key Wrapping Failed");
    }

    return wrappedKey;
}

Key unwrap_key(const WrappedKey& wrappedKey, const Key& kek, const Nonce& nonce)
{
    if (!kek.data())
    {
        throw std::invalid_argument("Empty KEK");
    }
    MasterKey masterKey{};

    if (crypto_aead_xchacha20poly1305_ietf_decrypt(masterKey.data(),
                                                   nullptr,
                                                   nullptr,
                                                   wrappedKey.data(),
                                                   wrappedKey.size(),
                                                   nullptr,
                                                   0,
                                                   nonce.data(),
                                                   kek.data()) != 0)
    {
        sodium_memzero(masterKey.data(), masterKey.size());

        throw std::runtime_error("Invalid Password or Corrupted Key");
    }

    return masterKey;
}