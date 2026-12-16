#include <openwinvault/crypto/random.hpp>

namespace
{
    template <class T>
    T generate()
    {
        openwinvault::crypto::init();
        T value{};
        randombytes_buf(value.data(), value.size());
        return value;
    }
} // namespace

void make_salt(Salt& salt)
{
    salt = generate<Salt>();
}

Nonce make_nonce()
{
    return generate<Nonce>();
}

FileId make_file_id()
{
    return generate<FileId>();
}
