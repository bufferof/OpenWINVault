#pragma once

#include <openwinvault/crypto/types.hpp>
WrappedKey wrap_key(const MasterKey& masterKey, const Key& kek, Nonce& nonce);
MasterKey unwrap_key(const WrappedKey& wrappedKey, const Key& kek, const Nonce& nonce);
