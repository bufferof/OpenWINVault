#include <openwinvault/crypto/secretstream.hpp>
#include <openwinvault/crypto/init.hpp>
#include <Windows.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace
{
    using Locker = openwinvault::crypto::SecretStream;
    namespace fs = std::filesystem;

    struct ConsoleMode
    {
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        DWORD mode{};

        explicit ConsoleMode(bool secret)
        {
            if (!GetConsoleMode(input, &mode) ||
                !SetConsoleMode(input,
                                secret ? (mode | ENABLE_LINE_INPUT) & ~ENABLE_ECHO_INPUT : mode))
            {
                throw std::runtime_error("Windows 콘솔에서 실행해 주세요.");
            }
        }

        ~ConsoleMode()
        {
            SetConsoleMode(input, mode);
        }
    };

    DWORD read_line(const char* prompt, wchar_t* buffer, DWORD capacity, bool secret = false)
    {
        ConsoleMode guard(secret);
        std::cout << prompt << std::flush;
        DWORD count = 0;
        if (!ReadConsoleW(guard.input, buffer, capacity, &count, nullptr) || !count ||
            buffer[count - 1] != L'\n')
        {
            throw std::runtime_error("입력이 취소되었거나 너무 깁니다.");
        }
        if (secret)
        {
            std::cout << '\n';
        }
        while (count && (buffer[count - 1] == L'\r' || buffer[count - 1] == L'\n'))
        {
            --count;
        }
        return count;
    }

    struct Password
    {
        SecureBuffer<4096> utf8;
        int length;

        explicit Password(const char* prompt)
        {
            SecureBuffer<2048> wide;
            auto* text = reinterpret_cast<wchar_t*>(wide.data());
            const auto count = read_line(prompt, text, 1024, true);
            length = WideCharToMultiByte(CP_UTF8,
                                         WC_ERR_INVALID_CHARS,
                                         text,
                                         count,
                                         reinterpret_cast<char*>(utf8.data()),
                                         4096,
                                         nullptr,
                                         nullptr);
            if (length <= 0)
            {
                throw std::runtime_error("비밀번호를 입력해 주세요.");
            }
        }

        std::string_view view() const
        {
            return {reinterpret_cast<const char*>(utf8.data()), static_cast<std::size_t>(length)};
        }
    };

    void run(int argc, wchar_t** argv)
    {
        if (argc > 2)
        {
            throw std::runtime_error("파일 하나만 지정해 주세요.");
        }
        std::cout << "\n  OpenWINVault   /   파일 잠금·해제\n\n";
        std::wstring path;
        if (argc == 2)
        {
            path = argv[1];
        }
        else
        {
            wchar_t buffer[32768];
            auto count = read_line("  파일 경로를 붙여넣으세요  > ", buffer, 32768);
            path.assign(buffer, count);
        }
        if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"')
        {
            path = path.substr(1, path.size() - 2);
        }
        if (path.empty())
        {
            return;
        }
        const auto file = fs::absolute(path);
        const bool locked = Locker::is_locked(file);
        const auto display = file.u8string();
        std::cout << "\n  대상    " << reinterpret_cast<const char*>(display.c_str())
            << "\n  작업    " << (locked ? "잠금 해제" : "파일 잠금") << "\n";
        if (!locked)
        {
            std::cout << "  비밀번호를 잊으면 복구할 수 없습니다. 시연용 복사본을 사용하세요.\n";
        }
        wchar_t confirmation[16];
        if (read_line("  계속하려면 Y 입력  > ", confirmation, 16) != 1 ||
            (confirmation[0] != L'Y' && confirmation[0] != L'y'))
        {
            std::cout << "  취소했습니다.\n";
            return;
        }
        const Password password("  비밀번호 (입력 숨김)  > ");
        if (locked)
        {
            Locker::unlock_file(file, password.view());
            std::cout << "\n  잠금 해제 완료. 원래 프로그램으로 파일을 열 수 있습니다.\n";
        }
        else
        {
            const Password repeat("  비밀번호 확인         > ");
            if (password.length != repeat.length ||
                sodium_memcmp(password.utf8.data(), repeat.utf8.data(), password.length) != 0)
            {
                throw std::runtime_error("비밀번호가 일치하지 않습니다.");
            }
            std::cout << "  64 KiB 청크 암호화 Merkle Tree 검증 원본 대조 중...\n"
                      << std::flush;
            Locker::lock_file(file, password.view());
            std::cout << "\n  잠금 완료. 해제하려면 같은 파일을 다시 지정하세요.\n";
        }
    }
} // namespace

int wmain(int argc, wchar_t** argv)
{
    auto previous = GetConsoleOutputCP();
    SetConsoleOutputCP(CP_UTF8);
    int result = 0;
    try
    {
        openwinvault::crypto::init();
        run(argc, argv);
    }
    catch (const std::exception& error)
    {
        std::cerr << "\n  작업 실패. 경로와 비밀번호를 확인하세요.\n  " << error.what() << "\n";
        result = 1;
    }
    std::cout << "\n  [Enter] 종료" << std::flush;
    wchar_t end[8];
    DWORD count{};
    ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), end, 8, &count, nullptr);
    SetConsoleOutputCP(previous);
    return result;
}
