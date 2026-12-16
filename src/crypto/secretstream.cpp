#include <openwinvault/crypto/secretstream.hpp>

#include <openwinvault/crypto/temp_file.hpp>
#include <Windows.h>
#include <system_error>
#include <sodium.h>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace openwinvault::crypto
{
    namespace
    {
        constexpr auto HEADER_SIZE = crypto_secretstream_xchacha20poly1305_HEADERBYTES;
        constexpr auto ABYTES = crypto_secretstream_xchacha20poly1305_ABYTES;

        class PendingOutput
        {
            std::filesystem::path path_;
            HANDLE handle_ = INVALID_HANDLE_VALUE;

        public:
            explicit PendingOutput(const std::filesystem::path& target)
            {
                for (int attempt = 0; attempt < 32; ++attempt)
                {
                    unsigned char random[16];
                    char hex[33];
                    randombytes_buf(random, sizeof random);
                    sodium_bin2hex(hex, sizeof hex, random, sizeof random);
                    path_ = target.parent_path() / (std::string(".owv-export-") + hex + ".tmp");
                    handle_ = CreateFileW(path_.c_str(),
                                          GENERIC_WRITE,
                                          0,
                                          nullptr,
                                          CREATE_NEW,
                                          FILE_ATTRIBUTE_TEMPORARY,
                                          nullptr);
                    if (handle_ != INVALID_HANDLE_VALUE)
                    {
                        return;
                    }
                    const auto error = GetLastError();
                    if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS)
                    {
                        throw std::system_error(
                            error, std::system_category(), "Create staging file failed");
                    }
                }
                throw std::runtime_error("Cannot create unique staging file");
            }

            PendingOutput(const PendingOutput&) = delete;
            PendingOutput& operator=(const PendingOutput&) = delete;

            ~PendingOutput() noexcept
            {
                if (handle_ != INVALID_HANDLE_VALUE)
                {
                    CloseHandle(handle_);
                }
                if (!path_.empty())
                {
                    DeleteFileW(path_.c_str());
                }
            }

            void write(const unsigned char* data, DWORD size)
            {
                while (size)
                {
                    DWORD written = 0;
                    if (!WriteFile(handle_, data, size, &written, nullptr))
                    {
                        throw std::system_error(
                            GetLastError(), std::system_category(), "Write staging file failed");
                    }
                    if (!written)
                    {
                        throw std::runtime_error("Incomplete staging write");
                    }
                    data += written;
                    size -= written;
                }
            }

            void publish(const std::filesystem::path& target)
            {
                if (!FlushFileBuffers(handle_))
                {
                    throw std::system_error(
                        GetLastError(), std::system_category(), "Flush staging file failed");
                }
                if (!CloseHandle(handle_))
                {
                    throw std::system_error(
                        GetLastError(), std::system_category(), "Close staging file failed");
                }
                handle_ = INVALID_HANDLE_VALUE;
                atomic_replace(path_, target);
                path_.clear();
            }
        };

        struct StreamState
        {
            crypto_secretstream_xchacha20poly1305_state value{};

            ~StreamState()
            {
                sodium_memzero(&value, sizeof(value));
            }

            StreamState() = default;
            StreamState(const StreamState&) = delete;
            StreamState& operator=(const StreamState&) = delete;
        };
    } // namespace

    void SecretStream::encrypt_file(const std::filesystem::path& input,
                                    const std::filesystem::path& output, const Key& key)
    {
        if (!key.data())
        {
            throw std::invalid_argument("Empty stream key");
        }
        std::ifstream in(input, std::ios::binary);

        if (!in)
        {
            throw std::runtime_error("File Open Failed!");
        }

        StreamState state;

        std::array<unsigned char, HEADER_SIZE> header{};

        if (crypto_secretstream_xchacha20poly1305_init_push(
                &state.value, header.data(), key.data()) != 0)
        {
            throw std::runtime_error("Stream init failed");
        }

        PendingOutput out(output);
        out.write(header.data(), static_cast<DWORD>(header.size()));

        SecureBuffer<CHUNK_SIZE> plaintext;

        std::vector<unsigned char> ciphertext(CHUNK_SIZE + ABYTES);

        while (true)
        {
            in.read(reinterpret_cast<char*>(plaintext.data()), plaintext.size());

            const auto read_size = in.gcount();

            if (in.bad() || (in.fail() && !in.eof()))
            {
                throw std::runtime_error("File Read Failed!");
            }

            // 청크 크기의 배수인 파일은 다음 읽기에서 빈 FINAL 레코드를 만든다.
            const bool is_final = in.eof();

            const unsigned char tag = is_final ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
                                               : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;

            unsigned long long encrypted_size = 0;

            const int result = crypto_secretstream_xchacha20poly1305_push(
                &state.value,
                ciphertext.data(),
                &encrypted_size,
                plaintext.data(),
                static_cast<unsigned long long>(read_size),
                nullptr,
                0,
                tag);

            if (result != 0)
            {
                throw std::runtime_error("Encryption Failed!");
            }

            out.write(ciphertext.data(), static_cast<DWORD>(encrypted_size));
            if (is_final)
            {
                break;
            }
        }
        in.clear();
        in.close();
        if (in.fail())
        {
            throw std::runtime_error("Input close failed");
        }
        out.publish(output);
    }

    void SecretStream::decrypt_file(const std::filesystem::path& input,
                                    const std::filesystem::path& output, const Key& key)
    {
        if (!key.data())
        {
            throw std::invalid_argument("Empty stream key");
        }
        std::ifstream in(input, std::ios::binary);

        if (!in)
        {
            throw std::runtime_error("File open failed");
        }

        StreamState state;

        std::array<unsigned char, HEADER_SIZE> header{};

        in.read(reinterpret_cast<char*>(header.data()), header.size());

        if (in.gcount() != header.size() || !in)
        {
            throw std::runtime_error("Invalid header");
        }

        if (crypto_secretstream_xchacha20poly1305_init_pull(
                &state.value, header.data(), key.data()) != 0)
        {
            throw std::runtime_error("Stream init failed");
        }

        std::vector<unsigned char> ciphertext(CHUNK_SIZE + ABYTES);

        SecureBuffer<CHUNK_SIZE> plaintext;

        PendingOutput out(output);

        bool final_received = false;

        while (true)
        {
            in.read(reinterpret_cast<char*>(ciphertext.data()), ciphertext.size());

            const auto read_size = in.gcount();

            if (in.bad() || (in.fail() && !in.eof()))
            {
                throw std::runtime_error("File read failed");
            }

            if (read_size == 0)
            {
                break;
            }

            if (read_size < ABYTES)
            {
                throw std::runtime_error("Invalid chunk size");
            }

            unsigned long long decrypted_size = 0;
            unsigned char tag = 0;

            const int result = crypto_secretstream_xchacha20poly1305_pull(
                &state.value,
                plaintext.data(),
                &decrypted_size,
                &tag,
                ciphertext.data(),
                static_cast<unsigned long long>(read_size),
                nullptr,
                0);

            if (result != 0)
            {
                throw std::runtime_error("Authentication failed");
            }

            if (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE &&
                tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL)
            {
                throw std::runtime_error("Unexpected tag");
            }

            // FINAL 뒤에 추가 데이터가 있으면 전체 출력을 폐기한다.
            if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL)
            {

                if (in.peek() != std::char_traits<char>::eof() || in.bad())
                {
                    throw std::runtime_error("Trailing data or read error");
                }

                final_received = true;
            }

            out.write(plaintext.data(), static_cast<DWORD>(decrypted_size));

            if (final_received)
            {
                break;
            }
        }

        if (!final_received)
        {
            throw std::runtime_error("Truncated encrypted file");
        }

        // 입력과 출력 경로가 같아도 교체할 수 있도록 입력 핸들을 먼저 닫는다.
        in.clear();
        in.close();
        if (in.fail())
        {
            throw std::runtime_error("Input close failed");
        }
        out.publish(output);
    }
} // namespace openwinvault::crypto
