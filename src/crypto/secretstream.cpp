#include <openwinvault/crypto/secretstream.hpp>

#include <openwinvault/crypto/temp_file.hpp>
#include <openwinvault/crypto/vault_config.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include "chunk_container.hpp"
#include <algorithm>
#include <optional>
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

            const std::filesystem::path& finish()
            {
                if (handle_ == INVALID_HANDLE_VALUE)
                {
                    return path_;
                }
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
                return path_;
            }

            void publish(const std::filesystem::path& target)
            {
                finish();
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

    namespace
    {
        using Key = SecretStream::Key;
        constexpr auto CHUNK_SIZE = SecretStream::CHUNK_SIZE;
        constexpr std::array<unsigned char, 8> magic{'O', 'W', 'V', 'L', 'O', 'C', 'K', 2};

        bool has_magic(const std::array<unsigned char, 8>& signature)
        {
            return std::equal(magic.begin(), magic.end() - 1, signature.begin());
        }

        Key read_config(std::ifstream& in, std::string_view password, unsigned char& version)
        {

            std::array<unsigned char, magic.size()> signature{};
            VaultConfig config{};
            in.read(reinterpret_cast<char*>(signature.data()), signature.size());
            in.read(reinterpret_cast<char*>(config.data()), config.size());
            version = signature.back();
            if (!in || !has_magic(signature) || (version != 1 && version != 2))
            {
                throw std::runtime_error("Invalid locked file");
            }
            return unlock_vault(password, config);
        }

        void encrypt_to(const std::filesystem::path& input, PendingOutput& out, const Key& key)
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

                const unsigned char tag = is_final
                                              ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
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
        }

        // 검증 모드에서는 복호화한 청크를 원본과 대조하고 디스크에 기록하지 않는다.
        void decrypt_to(std::ifstream& in, const Key& key, PendingOutput* out,
                        std::ifstream* original)
        {
            if (!key.data())
            {
                throw std::invalid_argument("Empty stream key");
            }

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

            std::optional<SecureBuffer<CHUNK_SIZE>> comparison;
            if (original)
            {
                comparison.emplace();
            }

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

                if (original)
                {
                    original->read(reinterpret_cast<char*>(comparison->data()), decrypted_size);
                    if (!*original ||
                        sodium_memcmp(comparison->data(), plaintext.data(), decrypted_size) != 0)
                    {
                        throw std::runtime_error("Original changed during encryption");
                    }
                }
                else
                {
                    out->write(plaintext.data(), static_cast<DWORD>(decrypted_size));
                }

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
            if (original && (original->peek() != std::char_traits<char>::eof() || original->bad()))
            {
                throw std::runtime_error("Original size changed");
            }
        }

        void validate_path(const std::filesystem::path& path)
        {
            const auto attributes = GetFileAttributesW(path.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES ||
                (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
                               FILE_ATTRIBUTE_READONLY)) ||
                !std::filesystem::is_regular_file(path) ||
                std::filesystem::hard_link_count(path) != 1 ||
                path.relative_path().wstring().find(L':') != std::wstring::npos)
            {
                throw std::runtime_error("Select one writable regular file without links");
            }
        }

        // 읽기와 검증 중에는 쓰기와 삭제를 막고, Windows 파일 교체 직전에 핸들을 닫는다.
        class InputGuard
        {
            HANDLE handle_;

        public:
            explicit InputGuard(const std::filesystem::path& path)
            {
                validate_path(path);
                handle_ = CreateFileW(path.c_str(),
                                      GENERIC_READ,
                                      FILE_SHARE_READ,
                                      nullptr,
                                      OPEN_EXISTING,
                                      FILE_ATTRIBUTE_NORMAL,
                                      nullptr);
                if (handle_ == INVALID_HANDLE_VALUE)
                {
                    throw std::runtime_error("Cannot lock input for reading");
                }
            }

            ~InputGuard()
            {
                CloseHandle(handle_);
            }

            InputGuard(const InputGuard&) = delete;
            InputGuard& operator=(const InputGuard&) = delete;
        };
    } // namespace

    void SecretStream::encrypt_file(const std::filesystem::path& input,
                                    const std::filesystem::path& output, const Key& key)
    {
        PendingOutput out(output);
        encrypt_to(input, out, key);
        out.publish(output);
    }

    void SecretStream::decrypt_file(const std::filesystem::path& input,
                                    const std::filesystem::path& output, const Key& key)
    {
        std::ifstream in(input, std::ios::binary);
        PendingOutput out(output);
        decrypt_to(in, key, &out, nullptr);
        out.publish(output);
    }

    bool SecretStream::is_locked(const std::filesystem::path& path)
    {
        validate_path(path);
        std::ifstream in(path, std::ios::binary);
        std::array<unsigned char, magic.size()> signature{};
        in.read(reinterpret_cast<char*>(signature.data()), signature.size());
        if (in.bad() || !in.is_open())
        {
            throw std::runtime_error("Cannot read input");
        }
        return has_magic(signature);
    }

    void SecretStream::lock_file(const std::filesystem::path& path, std::string_view password)
    {
        std::optional<InputGuard> guard(std::in_place, path);
        if (is_locked(path))
        {
            throw std::invalid_argument("Already locked");
        }
        const auto key = generate_master_key();
        const auto config = make_vault_config(password, key);
        PendingOutput out(path);
        out.write(magic.data(), static_cast<DWORD>(magic.size()));
        out.write(config.data(), static_cast<DWORD>(config.size()));
        container::write(path, key, [&](std::span<const unsigned char> bytes) {
            out.write(bytes.data(), static_cast<DWORD>(bytes.size()));
        });
        {
            std::ifstream check(out.finish(), std::ios::binary);
            std::ifstream original(path, std::ios::binary);
            unsigned char version{};
            const auto recovered = read_config(check, password, version);
            if (version != 2 || !original)
            {
                throw std::runtime_error("Invalid staged file");
            }
            SecureBuffer<chunk_size> comparison;
            container::read(check, recovered, [&](std::span<const unsigned char> bytes) {
                original.read(reinterpret_cast<char*>(comparison.data()), bytes.size());
                if (!original || sodium_memcmp(comparison.data(), bytes.data(), bytes.size()) != 0)
                {
                    throw std::runtime_error("File verification failed");
                }
            });
            if (original.peek() != std::char_traits<char>::eof() || original.bad())
            {
                throw std::runtime_error("Original size changed");
            }
        }
        out.finish();
        guard.reset();
        out.publish(path);
    }

    void SecretStream::unlock_file(const std::filesystem::path& path, std::string_view password)
    {
        std::optional<InputGuard> guard(std::in_place, path);
        std::ifstream in(path, std::ios::binary);
        unsigned char version{};
        const auto key = read_config(in, password, version);
        PendingOutput out(path);
        if (version == 1)
        {
            // 기존 OWVLOCK v1 파일은 SecretStream으로만 복호화한다.
            decrypt_to(in, key, &out, nullptr);
        }
        else
        {
            container::read(in, key, [&](std::span<const unsigned char> bytes) {
                out.write(bytes.data(), static_cast<DWORD>(bytes.size()));
            });
            in.close();
            if (in.fail())
            {
                throw std::runtime_error("Input close failed");
            }
        }
        out.finish();
        guard.reset();
        out.publish(path);
    }
} // namespace openwinvault::crypto
