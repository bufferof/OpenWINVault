#ifndef CRYPTORANDOM_H
#define CRYPTORANDOM_H

#include <sodium.h>
#include <array>

void make_salt(std::array<unsigned char, crypto_pwhash_SALTBYTES>& salt);

#endif