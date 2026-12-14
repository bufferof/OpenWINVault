#include <Windows.h>
#include <winfsp/winfsp.h>
#include <sodium.h>

#include <iostream>

int main()
{
    if (sodium_init() < 0)
    {
        std::cerr << "[!] libsodium initialization failed\n";
        return 1;
    }

    std::cout << "[+] libsodium initialized\n";

    const NTSTATUS status = FspLoad(nullptr);

    if (!NT_SUCCESS(status))
    {
        std::cerr << "[!] WinFsp initialization failed: 0x"
            << std::hex
            << static_cast<unsigned long>(status)
            << '\n';

        return 1;
    }

    std::cout << "[+] WinFsp initialized\n";

    return 0;
}