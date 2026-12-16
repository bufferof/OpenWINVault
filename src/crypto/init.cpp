#include <openwinvault/crypto/init.hpp>
#include <sodium.h>
#include <stdexcept>

namespace openwinvault::crypto
{

    void init()
    {
        if (sodium_init() < 0)
        {
            throw std::runtime_error("[Module] Failed to init libsodium");
        }
    }
} // namespace openwinvault::crypto