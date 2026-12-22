#include "test_support.hpp"
#include <openwinvault/crypto/vault_config.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/file_header.hpp>
#include <openwinvault/crypto/secretstream.hpp>
#include <sodium.h>
#include <Windows.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;
using Stream = openwinvault::crypto::SecretStream;

namespace
{
    using tests::require;

    void write_file(const fs::path& path, const std::string& contents)
    {
        std::ofstream out(path, std::ios::binary);
        out.write(contents.data(), contents.size());
        out.close();
        require(bool(out), "fixture write failed");
    }

    std::string read_file(const fs::path& path)
    {
        std::ifstream in(path, std::ios::binary);
        require(bool(in), "fixture read failed");
        return {std::istreambuf_iterator<char>(in), {}};
    }

    void check_staging_cleanup(const fs::path& directory)
    {
        for (const auto& entry : fs::directory_iterator(directory))
        {
            require(entry.path().filename().string().find(".owv-export-") != 0,
                    "plaintext staging file leaked");
        }
    }

    struct TestDir
    {
        fs::path path;

        TestDir()
        {
            unsigned char random[16];
            char hex[33];
            randombytes_buf(random, sizeof random);
            sodium_bin2hex(hex, sizeof hex, random, sizeof random);
            path = fs::temp_directory_path() / (std::string("owv-tests-") + hex);
            require(fs::create_directory(path), "test directory creation failed");
        }

        ~TestDir()
        {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    };
} // namespace

namespace tests
{
    void test_secretstream()
    {
        TestDir directory;
        const auto input = directory.path / "input";
        const auto encrypted = directory.path / "encrypted";
        const auto output = directory.path / "output";
        Stream::Key key{};
        Stream::Key wrong_key{};
        randombytes_buf(key.data(), key.size());
        randombytes_buf(wrong_key.data(), wrong_key.size());
        constexpr auto stream_chunk_size = Stream::CHUNK_SIZE;
        constexpr std::array<std::size_t, 6> sizes{0,
                                                   1,
                                                   stream_chunk_size - 1,
                                                   stream_chunk_size,
                                                   stream_chunk_size + 1,
                                                   2 * stream_chunk_size};

        for (size_t size : sizes)
        {
            std::string plaintext(size, '\0');
            for (size_t i = 0; i < size; ++i)
            {
                plaintext[i] = static_cast<char>(i % 251);
            }
            write_file(input, plaintext);
            Stream::encrypt_file(input, encrypted, key);
            write_file(output, "KEEP");
            Stream::decrypt_file(encrypted, output, key);
            require(read_file(output) == plaintext, "roundtrip failed");
            check_staging_cleanup(directory.path);
        }

        // 두 번째 청크에서 실패해도 앞서 복호화한 평문을 공개하지 않아야 한다.
        write_file(input, std::string(2 * stream_chunk_size, 'x'));
        Stream::encrypt_file(input, encrypted, key);
        const auto valid_ciphertext = read_file(encrypted);

        write_file(output, "KEEP");
        expect_rejection([&] { Stream::encrypt_file(directory.path / "missing", output, key); },
                         "missing input accepted");
        require(read_file(output) == "KEEP", "failed encryption damaged output");
        check_staging_cleanup(directory.path);

        const auto original = read_file(input);
        Stream::encrypt_file(input, input, key);
        Stream::decrypt_file(input, input, key);
        require(read_file(input) == original, "in-place encryption damaged input");
        check_staging_cleanup(directory.path);

        auto expect_export_failure = [&](const std::string& ciphertext,
                                         const Stream::Key& supplied_key) {
            write_file(encrypted, ciphertext);
            for (bool output_exists : {true, false})
            {
                if (output_exists)
                {
                    write_file(output, "KEEP");
                }
                else
                {
                    fs::remove(output);
                }
                bool rejected = false;
                try
                {
                    Stream::decrypt_file(encrypted, output, supplied_key);
                }
                catch (const std::exception&)
                {
                    rejected = true;
                }
                require(rejected, "invalid input accepted");
                if (output_exists)
                {
                    require(read_file(output) == "KEEP", "existing output damaged");
                }
                else
                {
                    require(!fs::exists(output), "failed export published output");
                }
                check_staging_cleanup(directory.path);
            }
        };

        expect_export_failure(valid_ciphertext, wrong_key);
        expect_export_failure(valid_ciphertext.substr(0, 10), key);
        expect_export_failure(valid_ciphertext.substr(0, valid_ciphertext.size() - 1), key);
        constexpr auto second_chunk_offset = crypto_secretstream_xchacha20poly1305_HEADERBYTES +
                                             stream_chunk_size +
                                             crypto_secretstream_xchacha20poly1305_ABYTES;
        auto tampered = valid_ciphertext;
        tampered.at(second_chunk_offset + 100) ^= 1;
        expect_export_failure(tampered, key);
        expect_export_failure(valid_ciphertext + "trailing", key);

        // 교체 대상이 잠겨 있으면 기존 파일이 유지되어야 한다.
        write_file(encrypted, valid_ciphertext);
        write_file(output, "KEEP");
        HANDLE lock =
            CreateFileW(output.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        require(lock != INVALID_HANDLE_VALUE, "cannot lock output");
        bool failed = false;
        try
        {
            Stream::decrypt_file(encrypted, output, key);
        }
        catch (const std::exception&)
        {
            failed = true;
        }
        CloseHandle(lock);
        require(failed, "locked output replacement should fail");
        require(read_file(output) == "KEEP", "replacement failure damaged output");
        check_staging_cleanup(directory.path);

        Stream::decrypt_file(encrypted, encrypted, key);
        require(read_file(encrypted) == read_file(input), "in-place export failed");
        check_staging_cleanup(directory.path);

        const auto sample = directory.path / L"한글 파일.bin";
        const std::string payload(Stream::CHUNK_SIZE + 13, 'x');
        write_file(sample, payload);
        require(!Stream::is_locked(sample), "plaintext recognized as locked");
        Stream::lock_file(sample, "테스트 pass");
        const auto locked = read_file(sample);
        require(locked != payload && Stream::is_locked(sample), "lock failed");
        expect_rejection([&] { Stream::lock_file(sample, "again"); }, "double lock accepted");
        expect_rejection([&] { Stream::unlock_file(sample, "wrong"); }, "wrong password accepted");
        require(read_file(sample) == locked, "wrong password damaged input");
        using namespace openwinvault::crypto;
        require(locked.substr(0, 8) == std::string("OWVLOCK\x02", 8), "new locker format missing");
        const auto header_start = locked.size() - FileHeader{}.size();
        require(locked.substr(header_start, 4) == std::string("OWF\x02", 4), "v2 header missing");
        const auto tree_start = header_start - 2 * merkle::Hash{}.size();
        auto reject_modified = [&](const std::string& damaged) {
            write_file(sample, damaged);
            expect_rejection([&] { Stream::unlock_file(sample, "테스트 pass"); },
                             "tampering accepted");
            require(read_file(sample) == damaged, "tamper failure changed input");
            check_staging_cleanup(directory.path);
        };
        for (auto offset :
             {8 + VaultConfig{}.size(), tree_start, header_start + 48, locked.size() - 1})
        {
            auto modified = locked;
            modified.at(offset) ^= 1;
            reject_modified(modified);
        }
        reject_modified(locked.substr(0, locked.size() - 1));
        reject_modified(locked + "x");
        write_file(sample, locked);
        Stream::unlock_file(sample, "테스트 pass");
        require(read_file(sample) == payload, "password roundtrip failed");
        check_staging_cleanup(directory.path);

        for (const auto size : {std::size_t{0}, chunk_size, 2 * chunk_size + 1})
        {
            const std::string source(size, 'z');
            write_file(sample, source);
            Stream::lock_file(sample, "fixture");
            Stream::unlock_file(sample, "fixture");
            require(read_file(sample) == source, "v2 boundary roundtrip");
        }

        // 이전 버전의 실제 레이아웃을 조립해 호환 복호화를 검증한다.
        const auto legacy_key = generate_master_key();
        const auto legacy_config = make_vault_config("legacy", legacy_key);
        write_file(input, payload);
        Stream::encrypt_file(input, encrypted, legacy_key);
        std::string legacy("OWVLOCK\x01", 8);
        legacy.append(reinterpret_cast<const char*>(legacy_config.data()), legacy_config.size());
        write_file(sample, legacy + read_file(encrypted));
        require(Stream::is_locked(sample), "legacy format not recognized");
        Stream::unlock_file(sample, "legacy");
        require(read_file(sample) == payload, "legacy unlock failed");
        check_staging_cleanup(directory.path);
    }
} // namespace tests
