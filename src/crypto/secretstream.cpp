#include <openwinvault/crypto/secretstream.hpp>

#include <openwinvault/crypto/temp_file.hpp>
#include <Windows.h>
#include <system_error>
#include <sodium.h>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace openwinvault::crypto {
	namespace {
		constexpr auto HEADER_SIZE = crypto_secretstream_xchacha20poly1305_HEADERBYTES;
		constexpr auto ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES;

        // Export-only staging file: never publish an incomplete plaintext.
        class PendingOutput {
            std::filesystem::path path_;
            HANDLE handle_ = INVALID_HANDLE_VALUE;
        public:
            explicit PendingOutput(const std::filesystem::path& target) {
                for (int attempt = 0; attempt < 32; ++attempt) {
                    unsigned char random[16];
                    char hex[33];
                    randombytes_buf(random, sizeof random);
                    sodium_bin2hex(hex, sizeof hex, random, sizeof random);
                    path_ = target.parent_path() / (std::string(".owv-export-") + hex + ".tmp");
                    handle_ = CreateFileW(path_.c_str(), GENERIC_WRITE, 0, nullptr,
                        CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
                    if (handle_ != INVALID_HANDLE_VALUE) return;
                    const auto error = GetLastError();
                    if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS)
                        throw std::system_error(error, std::system_category(), "Create staging file failed");
                }
                throw std::runtime_error("Cannot create unique staging file");
            }
            PendingOutput(const PendingOutput&) = delete;
            PendingOutput& operator=(const PendingOutput&) = delete;
            ~PendingOutput() noexcept {
                if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
                if (!path_.empty()) DeleteFileW(path_.c_str());
            }
            void write(const unsigned char* data, DWORD size) {
                while (size) {
                    DWORD written = 0;
                    if (!WriteFile(handle_, data, size, &written, nullptr))
                        throw std::system_error(GetLastError(), std::system_category(), "Write staging file failed");
                    if (!written) throw std::runtime_error("Incomplete staging write");
                    data += written;
                    size -= written;
                }
            }
            void publish(const std::filesystem::path& target) {
                if (!FlushFileBuffers(handle_))
                    throw std::system_error(GetLastError(), std::system_category(), "Flush staging file failed");
                if (!CloseHandle(handle_))
                    throw std::system_error(GetLastError(), std::system_category(), "Close staging file failed");
                handle_ = INVALID_HANDLE_VALUE;
                atomic_replace(path_, target);
                path_.clear();
            }
        };

        struct WipeBuffer {
            std::vector<unsigned char>& buffer;
            ~WipeBuffer() { sodium_memzero(buffer.data(), buffer.size()); }
        };

		struct StreamState {
			crypto_secretstream_xchacha20poly1305_state value{};

			~StreamState() {
				sodium_memzero(&value, sizeof(value));
			}

			StreamState() = default;
			StreamState(const StreamState&) = delete;
			StreamState& operator=(const StreamState&) = delete;
		};
	}

	void SecretStream::encrypt_file(const std::filesystem::path& input, const std::filesystem::path& output, const Key& key)
	{
		std::ifstream in(input, std::ios::binary);
		std::ofstream out(output, std::ios::binary);

		if (!in || !out) throw std::runtime_error("File Open Failed!");

		StreamState state;

		std::array<unsigned char, HEADER_SIZE> header{};

		//스트림 초기화
		if (crypto_secretstream_xchacha20poly1305_init_push(
			&state.value,
			header.data(),
			key.data()
		) != 0) throw std::runtime_error("Stream init failed");

		//헤더 저장
		out.write(
            reinterpret_cast<const char*>(header.data()), 
            static_cast<std::streamsize>(header.size())
        );

		if (!out) throw std::runtime_error("Header Write Failed!");

		//청크 버퍼 생성
		std::vector<unsigned char> notEncodedText(CHUNK_SIZE);

		std::vector<unsigned char> ciphertext(CHUNK_SIZE + ABYTES);

		while (1) {
			in.read(reinterpret_cast<char*>(notEncodedText.data()), notEncodedText.size());

			const auto readSize = in.gcount();

			if (in.bad() || (in.fail() && !in.eof())) throw std::runtime_error("File Read Failed!");

			const bool isFinal = in.eof();

			const unsigned char tag = isFinal ? crypto_secretstream_xchacha20poly1305_TAG_FINAL : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;

			unsigned long long encryptedSize = 0;

			const int res = crypto_secretstream_xchacha20poly1305_push(
				&state.value,
				ciphertext.data(),
				&encryptedSize,
				notEncodedText.data(),
				static_cast<unsigned long long>(readSize),
				nullptr,
				0,
				tag
			);

			if (res != 0) throw std::runtime_error("Encryption Failed!");

			//암호 저장
			out.write(reinterpret_cast<const char*>(ciphertext.data()), encryptedSize);

			if (!out) throw std::runtime_error("File Write Failed!");
			if (isFinal) break;
		}
		out.close();

		if (!out) throw std::runtime_error("File Closing Failed!");
	}

    void SecretStream::decrypt_file(
        const std::filesystem::path& input,
        const std::filesystem::path& output,
        const Key& key
    ) {
        std::ifstream in(input, std::ios::binary);
        // Keep the destination untouched until the entire stream is authenticated.

        if (!in) {
            throw std::runtime_error("File open failed");
        }

        StreamState state;

        std::array<unsigned char, HEADER_SIZE> header{};

        // 저장된 헤더 읽기
        in.read(
            reinterpret_cast<char*>(header.data()),
            header.size()
        );

        if (in.gcount() != header.size() || !in) {
            throw std::runtime_error("Invalid header");
        }

        // 복호화 상태 초기화
        if (crypto_secretstream_xchacha20poly1305_init_pull(
            &state.value,
            header.data(),
            key.data()
        ) != 0) {
            throw std::runtime_error("Stream init failed");
        }

        // 버퍼 생성
        std::vector<unsigned char> ciphertext(
            CHUNK_SIZE + ABYTES
        );

        std::vector<unsigned char> plaintext(CHUNK_SIZE);

        WipeBuffer wipe{plaintext};
        PendingOutput out(output);

        bool final_received = false;

        // 청크 단위 복호화
        while (true) {
            in.read(
                reinterpret_cast<char*>(ciphertext.data()),
                ciphertext.size()
            );

            const auto read_size = in.gcount();

            if (in.bad() || (in.fail() && !in.eof())) {
                throw std::runtime_error("File read failed");
            }

            if (read_size == 0) {
                break;
            }

            if (read_size < ABYTES) {
                throw std::runtime_error("Invalid chunk size");
            }

            unsigned long long decrypted_size = 0;
            unsigned char tag = 0;

            const int result =
                crypto_secretstream_xchacha20poly1305_pull(
                    &state.value,
                    plaintext.data(),
                    &decrypted_size,
                    &tag,
                    ciphertext.data(),
                    static_cast<unsigned long long>(read_size),
                    nullptr,
                    0
                );

            if (result != 0) {
                throw std::runtime_error(
                    "Authentication failed"
                );
            }

            if (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE &&
                tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
                throw std::runtime_error("Unexpected tag");
            }

            // 찐막 청크 확인
            if (tag ==
                crypto_secretstream_xchacha20poly1305_TAG_FINAL) {

                if (in.peek() != std::char_traits<char>::eof()
                    || in.bad()) {
                    throw std::runtime_error("Trailing data or read error");
                }

                final_received = true;
            }

            // 인증된 평문 저장
            out.write(plaintext.data(), static_cast<DWORD>(decrypted_size));

            if (final_received) {
                break;
            }
        }

        // 파일 잘렸는지 검증
        if (!final_received) {
            throw std::runtime_error(
                "Truncated encrypted file"
            );
        }

        // Release the input handle before replacing it (also supports in-place export).
        in.clear();
        in.close();
        if (in.fail()) throw std::runtime_error("Input close failed");
        out.publish(output);
    }
}
