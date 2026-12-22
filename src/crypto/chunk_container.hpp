#pragma once
#include <openwinvault/crypto/file_header.hpp>
#include <filesystem>
#include <fstream>
#include <functional>

namespace openwinvault::crypto::container
{
    using Sink = std::function<void(std::span<const unsigned char>)>;
    FileHeader sign(const FileKey& key, const FileRevision& revision, std::uint64_t length,
                    const merkle::Hash& root);
    merkle::Hash finish_tree(std::size_t count, std::vector<merkle::Hash>& nodes);
    void write(const std::filesystem::path& path, const MasterKey& master, const Sink& output);
    void read(std::ifstream& input, const MasterKey& master, const Sink& output);
} // namespace openwinvault::crypto::container
