#include <openwinvault/crypto/file_key.hpp>
#include <algorithm>
#include <stdexcept>

FileKey derive_file_key(const MasterKey& master_key, const FileId& file_id)
{
    if (!master_key.data())
    {
        throw std::invalid_argument("Empty master key");
    }

    constexpr char domain[] = "OpenWINVault/file-key/v1";
    std::array<unsigned char, sizeof(domain) - 1 + FileId{}.size()> derivation_input{};
    std::copy_n(domain, sizeof(domain) - 1, derivation_input.begin());
    std::copy(file_id.begin(), file_id.end(), derivation_input.end() - file_id.size());

    FileKey key;
    if (crypto_generichash(key.data(),
                           key.size(),
                           derivation_input.data(),
                           derivation_input.size(),
                           master_key.data(),
                           master_key.size()) != 0)
    {
        throw std::runtime_error("File key derivation failed");
    }
    return key;
}
