#include <openwinvault/crypto/temp_file.hpp>
#include <Windows.h>
#include <system_error>

void atomic_replace(const std::filesystem::path& tempFile, const std::filesystem::path& targetFile)
{
    if (!MoveFileExW(tempFile.c_str(),
                     targetFile.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        throw std::system_error(GetLastError(), std::system_category(), "File Replacement Failed!");
    }
}