#include "test_support.hpp"
#include <openwinvault/crypto/init.hpp>
#include <iostream>

int main()
{
    try
    {
        openwinvault::crypto::init();
        tests::test_secure_buffer();
        tests::test_key_wrap();
        tests::test_file_key();
        tests::test_chunk_cipher();
        tests::test_integrity();
        tests::test_merkle_tree();
        tests::test_vault_config();
        tests::test_secretstream();
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
