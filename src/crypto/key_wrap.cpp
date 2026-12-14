#include<openwinvault/crypto/key_wrap.hpp>

#include <stdexcept>

WrappedKey wrap_key(const Key& masterKey, const Key& kek, Nonce& nonce)
{
	WrappedKey wrappedKey{};

	randombytes_buf(nonce.data(), nonce.size());

	if (crypto_aead_xchacha20poly1305_ietf_encrypt(
		wrappedKey.data(),
		nullptr,
		masterKey.data(),
		masterKey.size(),
		nullptr,
		0,
		nullptr,
		nonce.data(),
		kek.data()
	) != 0) throw std::runtime_error("Key Wrapping Failed");

	return wrappedKey;
}

Key unwrap_key(const WrappedKey& wrappedKey, const Key& kek, const Nonce& nonce)
{
	Key masterKey{};

	if (crypto_aead_xchacha20poly1305_ietf_decrypt(
		masterKey.data(),
		nullptr,
		nullptr,
		wrappedKey.data(),
		wrappedKey.size(),
		nullptr,
		0,
		nonce.data(),
		kek.data()
	) != 0) {
		sodium_memzero(masterKey.data(), masterKey.size());

		throw std::runtime_error("Invalid Password or Corrupted Key");
	}

	return masterKey;
}