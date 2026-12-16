#include <openwinvault/crypto/key_manager.hpp>

MasterKey generate_master_key()
{
    MasterKey key{};

    crypto_aead_xchacha20poly1305_ietf_keygen(key.data());

    return key;
}