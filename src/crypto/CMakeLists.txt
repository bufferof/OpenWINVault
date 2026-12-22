find_package(unofficial-sodium CONFIG REQUIRED)

add_library(vault_crypto STATIC
    init.cpp
    random.cpp
    kdf.cpp
    key_manager.cpp
    key_wrap.cpp
    file_key.cpp
    file_header.cpp
    merkle_tree.cpp
    vault_config.cpp
    chunk_cipher.cpp
    chunk_container.cpp
    secretstream.cpp
    temp_file.cpp
)

target_include_directories(vault_crypto PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(vault_crypto PUBLIC
    unofficial-sodium::sodium
)