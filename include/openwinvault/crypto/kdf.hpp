#ifndef KDF_H
#define KDF_H

#include <array>
#include <string_view>
#include <sodium.h>

using Key = std::array<unsigned char, 32>;
using Salt = std::array<unsigned char, crypto_pwhash_argon2id_SALTBYTES>;

Key generate_key(std::string_view password, const Salt& saltValue);

#endif