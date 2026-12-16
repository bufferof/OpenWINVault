#pragma once
#include <openwinvault/crypto/types.hpp>
#include <span>
#include <string_view>

namespace openwinvault::crypto
{
    // v1: signature(4), algorithm(4), ops(8), memory(8), salt(16), nonce(24), wrapped key(48).
    using VaultConfig = std::array<unsigned char, 112>;
    VaultConfig make_vault_config(std::string_view password, const MasterKey& master);
    MasterKey unlock_vault(std::string_view password, std::span<const unsigned char> config);
} // namespace openwinvault::crypto
