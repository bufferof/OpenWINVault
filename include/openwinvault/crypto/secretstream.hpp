#pragma once

#include <array>
#include <filesystem>
#include <cstddef>

namespace openwinvault::crypto {
	class SecretStream {
	public:
		static constexpr std::size_t KEY_SIZE = 32;
		static constexpr std::size_t CHUNK_SIZE = 64 * 1024;
		
		using Key = std::array<unsigned char, KEY_SIZE>;

		static void encrypt_file(
			const std::filesystem::path& input,
			const std::filesystem::path& output,
			const Key& key
		);

		static void decrypt_file(
			const std::filesystem::path& input,
			const std::filesystem::path& output,
			const Key& key
		);
	};
}