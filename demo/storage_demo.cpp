#include <openwinvault/crypto/init.hpp>
#include <openwinvault/crypto/file_header.hpp>
#include <openwinvault/crypto/key_manager.hpp>
#include <openwinvault/crypto/random.hpp>
#include <Windows.h>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>

namespace fs = std::filesystem;
using namespace openwinvault::crypto;

namespace
{
    constexpr std::size_t record_size = chunk_size + Nonce{}.size() +
                                        crypto_aead_xchacha20poly1305_ietf_ABYTES;
    constexpr std::size_t target = 5;
    constexpr std::size_t offset = 128;

    // 시연용 고정 크기 청크만 사용한다. 매 실행마다 새 디렉터리를 만든다.
    struct Sandbox
    {
        fs::path path;
        Sandbox()
        {
            const auto id = make_file_id();
            char name[33];
            sodium_bin2hex(name, sizeof name, id.data(), id.size());
            path = fs::temp_directory_path() / (std::string("owv-demo-") + name);
            if (!fs::create_directory(path))
            {
                throw std::runtime_error("Demo directory unavailable");
            }
        }
        ~Sandbox()
        {
            std::error_code error;
            fs::remove(path / "sample.owv", error);
            fs::remove(path / "sample.tree", error);
            fs::remove(path, error);
        }
    };

    using Bytes = std::span<const unsigned char>;

    void write_at(const fs::path& path, std::size_t position, Bytes bytes)
    {
        std::fstream file;
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file.open(path, std::ios::binary | std::ios::in | std::ios::out);
        file.seekp(position);
        file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        file.close();
    }

    void read_at(const fs::path& path, std::size_t position, std::span<unsigned char> bytes)
    {
        std::ifstream file;
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file.open(path, std::ios::binary);
        file.seekg(position);
        file.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    }

    class DemoDisk final : public FileSource
    {
        fs::path data_;
        fs::path tree_;

        static std::size_t record_offset(std::size_t index)
        {
            return FileHeader{}.size() + record_size * index;
        }

        void write_record(std::size_t index, const EncryptedChunk& record)
        {
            write_at(data_, record_offset(index), record.nonce);
            write_at(data_, record_offset(index) + record.nonce.size(), record.ciphertext);
        }

    public:
        mutable std::size_t reads = 0;
        mutable std::size_t proofs = 0;

        DemoDisk(const fs::path& folder, const SealedFile& sample)
            : data_(folder / "sample.owv"), tree_(folder / "sample.tree")
        {
            std::ofstream(data_, std::ios::binary).close();
            std::ofstream(tree_, std::ios::binary).close();
            write_at(data_, 0, sample.header);
            for (std::size_t i = 0; i < sample.chunks.size(); ++i)
            {
                write_record(i, sample.chunks[i]);
            }
            for (std::size_t i = 0; i < sample.nodes.size(); ++i)
            {
                write_at(tree_, i * merkle::Hash{}.size(), sample.nodes[i]);
            }
        }

        FileHeader read_header() const override
        {
            FileHeader header{};
            read_at(data_, 0, header);
            return header;
        }

        std::size_t record_count() const override
        {
            return (fs::file_size(data_) - FileHeader{}.size()) / record_size;
        }

        std::size_t node_count() const override
        {
            return fs::file_size(tree_) / merkle::Hash{}.size();
        }

        EncryptedChunk read_record(std::size_t index) const override
        {
            EncryptedChunk record{};
            record.ciphertext.resize(record_size - record.nonce.size());
            read_at(data_, record_offset(index), record.nonce);
            read_at(data_, record_offset(index) + record.nonce.size(), record.ciphertext);
            ++reads;
            return record;
        }

        merkle::Hash read_node(std::size_t position) const override
        {
            merkle::Hash hash{};
            read_at(tree_, (position - 2) * hash.size(), hash);
            ++proofs;
            return hash;
        }

        // 일회용 샘플 전용. 전원 장애 복구나 동시 쓰기를 지원하지 않는다.
        void apply(const ChunkUpdate& update)
        {
            if (read_header() != update.previous)
            {
                throw std::runtime_error("Stale revision");
            }
            write_record(update.index, update.replacement);
            for (const auto& node : update.path)
            {
                write_at(tree_, (node.position - 2) * node.hash.size(), node.hash);
            }
            write_at(data_, 0, update.next);
        }

        void flip_one_bit()
        {
            const auto position = record_offset(target) + Nonce{}.size() + offset;
            std::array<unsigned char, 1> byte{};
            read_at(data_, position, byte);
            byte[0] ^= 1;
            write_at(data_, position, byte);
        }
    };

    void step(bool automatic)
    {
        if (!automatic)
        {
            std::cout << "\n  [Enter] 다음 단계" << std::flush;
            std::cin.get();
        }
    }

    void show_status(const VerifiedFile& file, std::string_view expected)
    {
        const auto chunk = file.read_chunk(target);
        std::string_view status(reinterpret_cast<const char*>(chunk.bytes.data() + offset), expected.size());
        if (status != expected)
        {
            throw std::runtime_error("Unexpected status");
        }
        std::cout << "  문서 상태    " << status << "\n";
    }

    void demonstrate(bool automatic)
    {
        Sandbox sandbox;
        const auto master = generate_master_key();
        FileRevision revision{make_file_id(), 1};
        std::vector<unsigned char> sample(16 * chunk_size, ' ');
        constexpr std::string_view original = "DRAFT";
        std::copy(original.begin(), original.end(), sample.begin() + target * chunk_size + offset);
        DemoDisk disk(sandbox.path, seal_file(master, revision, sample));
        sodium_memzero(sample.data(), sample.size());

        std::cout << "\n  OpenWINVault    /    Storage Demo\n"
                     "  ============================================\n"
                     "\n  01   암호화 저장 완료\n"
                     "  샘플 문서    1 MiB   /   16개 청크   /   64 KiB\n"
                     "  저장 파일    sample.owv + sample.tree\n";
        const auto encrypted = disk.read_record(target);
        char hex[33];
        sodium_bin2hex(hex, sizeof hex, encrypted.ciphertext.data() + offset, 16);
        std::cout << "  암호문 일부  " << hex << "\n";
        disk.reads = 0;
        step(automatic);

        const VerifiedFile file(master, revision, disk);
        std::cout << "\n  02   6번째 청크만 찾아서 복호화\n";
        show_status(file, original);
        std::cout << "  읽은 청크    " << disk.reads << " / 16   |   인증 경로 " << disk.proofs << "개\n";
        if (disk.reads != 1 || disk.proofs != 4)
        {
            throw std::runtime_error("Unexpected read count");
        }
        step(automatic);

        constexpr std::array<unsigned char, 5> change{'F','I','N','A','L'};
        const auto update = file.prepare_write(target, offset, change);
        disk.apply(update);
        ++revision.generation;
        const VerifiedFile updated(master, revision, disk);
        std::cout << "\n  03   5바이트 수정 후 디스크에서 다시 읽기\n";
        show_status(updated, "FINAL");
        std::cout << "  변경 범위    청크 1개 + 해시 " << update.path.size() << "개 + 헤더\n";
        step(automatic);

        std::cout << "\n  04   저장된 암호문 1비트 변조\n";
        disk.flip_one_bit();
        try
        {
            updated.read_chunk(target);
        }
        catch (const std::runtime_error& error)
        {
            if (std::string_view(error.what()) != "Invalid Merkle proof")
            {
                throw;
            }
            std::cout << "  [차단]       Merkle 검증 실패로 평문 반환 거부\n";
            return;
        }
        throw std::runtime_error("Tampering was not detected");
    }
}

int main(int argc, char** argv)
{
    const bool automatic = argc > 1 && std::string_view(argv[1]) == "--auto";
    const auto codepage = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
    int result = 0;
    try
    {
        openwinvault::crypto::init();
        demonstrate(automatic);
        std::cout << "\n  PASS   모든 시연 단계 통과\n";
    }
    catch (const std::exception& error)
    {
        std::cerr << "\n  FAIL   " << error.what() << "\n";
        result = 1;
    }
    if (!automatic)
    {
        std::cout << "\n  [Enter] 종료" << std::flush;
        std::cin.get();
    }
    SetConsoleOutputCP(codepage);
    return result;
}
