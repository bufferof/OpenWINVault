#pragma once

#include <openwinvault/crypto/secure_buffer.hpp>
#include <array>
using Key = SecureBuffer<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>;
using MasterKey = Key;
using FileKey = Key;
using Salt = std::array<unsigned char, crypto_pwhash_SALTBYTES>;
using Nonce = std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES>;
using FileId = std::array<unsigned char, 16>;
using WrappedKey = std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES +
                                                 crypto_aead_xchacha20poly1305_ietf_ABYTES>;
