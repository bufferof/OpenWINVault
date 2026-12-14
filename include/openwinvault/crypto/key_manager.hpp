#ifndef KEYMANAGER_H
#define KEYMANAGER_H

#include <sodium.h>
#include <array>

using MasterKey = std::array<unsigned char, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>;
MasterKey generate_master_key();

#endif