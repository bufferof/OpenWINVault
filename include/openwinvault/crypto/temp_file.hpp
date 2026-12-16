#pragma once

#include <filesystem>
#include <utility>

class TempFile
{
private:
    std::filesystem::path path_;
    bool committed_ = false;

public:
    explicit TempFile(std::filesystem::path path) : path_(std::move(path))
    {
    }

    ~TempFile() noexcept
    {
        if (!committed_)
        {
            std::error_code EC;
            std::filesystem::remove(path_, EC);
        }
    }

    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    const std::filesystem::path& path() const
    {
        return path_;
    }

    void commit() noexcept
    {
        committed_ = true;
    }
};

void atomic_replace(const std::filesystem::path& tempFile, const std::filesystem::path& targetFile);