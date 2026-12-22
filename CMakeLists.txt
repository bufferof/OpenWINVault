cmake_minimum_required(VERSION 3.20)

if (POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
    set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT
        "$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>"
    )
endif()

project(OpenWINVault LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# WinFsp SDK
set(WINFSP_ROOT
    "C:/Program Files (x86)/WinFsp"
    CACHE PATH "WinFsp SDK directory"
)

# Dependencies
find_package(unofficial-sodium CONFIG REQUIRED)

find_path(WINFSP_INCLUDE_DIR
    NAMES winfsp/winfsp.h
    HINTS "${WINFSP_ROOT}/inc"
    REQUIRED
)

find_library(WINFSP_LIBRARY
    NAMES winfsp-x64
    HINTS "${WINFSP_ROOT}/lib"
    REQUIRED
)

# WinFsp imported target
add_library(WinFsp::WinFsp UNKNOWN IMPORTED)

set_target_properties(WinFsp::WinFsp PROPERTIES
    IMPORTED_LOCATION "${WINFSP_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${WINFSP_INCLUDE_DIR}"
)

# Executable
add_executable(OpenWINVault
    src/main.cpp
)

add_subdirectory(src/crypto)

set_target_properties(OpenWINVault PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

# Linking
target_link_libraries(OpenWINVault PRIVATE
    unofficial-sodium::sodium
    WinFsp::WinFsp
    delayimp
    vault_crypto
)

# Compiler options
target_compile_options(OpenWINVault PRIVATE
    /Zc:__cplusplus
)

# Linker options
target_link_options(OpenWINVault PRIVATE
    "/DELAYLOAD:winfsp-x64.dll"
)

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

add_executable(StorageDemo demo/storage_demo.cpp)
target_link_libraries(StorageDemo PRIVATE vault_crypto)
target_compile_options(StorageDemo PRIVATE /utf-8)
add_custom_command(TARGET StorageDemo POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE_DIR:unofficial-sodium::sodium>/../bin/libsodium.dll"
    "$<TARGET_FILE_DIR:StorageDemo>")
if(BUILD_TESTING)
    add_test(NAME StorageDemoSmoke COMMAND StorageDemo --auto)
endif()

add_executable(FileLocker demo/file_locker.cpp)
target_link_libraries(FileLocker PRIVATE vault_crypto)
target_compile_options(FileLocker PRIVATE /utf-8)
add_custom_command(TARGET FileLocker POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE_DIR:unofficial-sodium::sodium>/../bin/libsodium.dll"
    "$<TARGET_FILE_DIR:FileLocker>")
