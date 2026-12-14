#ifndef KEYWRAP_H
#define KEYWRAP_H

#include <sodium.h>
#include <array>

using Key = std::array<unsigned char, 32>;
using Nonce = std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES>;
using WrappedKey = std::array<unsigned char, 32 + crypto_aead_xchacha20poly1305_ietf_ABYTES>;

WrappedKey wrap_key(const Key& masterKey, const Key& kek, Nonce& nonce);
Key unwrap_key(const WrappedKey& wrappedKey, const Key& kek, const Nonce& nonce);

#endif