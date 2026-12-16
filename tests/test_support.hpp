#pragma once

#include <openwinvault/crypto/types.hpp>
#include <stdexcept>

namespace tests
{
    inline void require(bool condition, const char* message)
    {
        if (!condition)
        {
            throw std::runtime_error(message);
        }
    }

    template <class Operation> void expect_rejection(Operation operation, const char* message)
    {
        try
        {
            operation();
        }
        catch (const std::runtime_error&)
        {
            return;
        }
        catch (const std::invalid_argument&)
        {
            return;
        }
        throw std::runtime_error(message);
    }

    inline bool keys_equal(const Key& left, const Key& right)
    {
        return left.size() == right.size() && left.size() != 0 &&
               sodium_memcmp(left.data(), right.data(), left.size()) == 0;
    }

    void test_secure_buffer();
    void test_key_wrap();
    void test_file_key();
    void test_chunk_cipher();
    void test_integrity();
    void test_merkle_tree();
    void test_vault_config();
    void test_secretstream();
} // namespace tests
