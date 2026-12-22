#pragma once

class FileHandle
{
public:
	FileHandle() noexcept;
	~FileHandle() noexcept;

	FileHandle(const FileHandle&) = delete;
	FileHandle& operator=(const FileHandle&) = delete;

	FileHandle(FileHandle&& other) noexcept;
	FileHandle& operator=(FileHandle&& other) noexcept;

	void read_at(std::uint64_t offset, std::span<unsigned char> buffer) const;

	void write_at(std::uint64_t offset, std::span<const unsigned char> buffer);

	std::uint64_t
};