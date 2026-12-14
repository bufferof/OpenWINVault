#include <openwinvault/crypto/random.hpp>

void make_salt(std::array<unsigned char, crypto_pwhash_SALTBYTES>& salt)
{
	randombytes_buf(salt.data(), salt.size());
}