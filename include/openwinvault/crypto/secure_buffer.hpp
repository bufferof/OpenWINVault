#pragma once

#include <openwinvault/crypto/init.hpp>
#include <sodium.h>
#include <cstddef>
#include <new>
#include <utility>

// 이동 후 원본은 빈 상태이며, 다시 대입하거나 clear()를 호출할 수 있다.
template <std::size_t N>
class SecureBuffer
{
    static_assert(N > 0);
    unsigned char* ptr_ = nullptr;

public:
    SecureBuffer()
    {
        openwinvault::crypto::init();
        ptr_ = static_cast<unsigned char*>(sodium_malloc(N));
        if (!ptr_)
        {
            throw std::bad_alloc();
        }
        clear();
    }

    ~SecureBuffer() noexcept
    {
        if (ptr_)
        {
            sodium_free(ptr_);
        }
    }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept : ptr_(std::exchange(other.ptr_, nullptr))
    {
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept
    {
        if (this != &other)
        {
            if (ptr_)
            {
                sodium_free(ptr_);
            }
            ptr_ = std::exchange(other.ptr_, nullptr);
        }
        return *this;
    }

    unsigned char* data() noexcept
    {
        return ptr_;
    }

    const unsigned char* data() const noexcept
    {
        return ptr_;
    }

    std::size_t size() const noexcept
    {
        return ptr_ ? N : 0;
    }

    void clear() noexcept
    {
        if (ptr_)
        {
            sodium_memzero(ptr_, N);
        }
    }
};
