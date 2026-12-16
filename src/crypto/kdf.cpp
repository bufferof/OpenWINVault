#include <openwinvault/crypto/kdf.hpp>
#include <stdexcept>

Key generate_key(std::string_view password, const Salt& saltValue)
{
    Key key{};

    int result = crypto_pwhash(key.data(),
                               key.size(),
                               password.data(),
                               password.size(),
                               saltValue.data(),
                               crypto_pwhash_OPSLIMIT_MODERATE,
                               crypto_pwhash_MEMLIMIT_MODERATE,
                               crypto_pwhash_ALG_ARGON2ID13);

    if (result != 0)
    {
        sodium_memzero(key.data(), key.size());
        throw std::runtime_error("Key Generating Failed");
    }

    return key;
}