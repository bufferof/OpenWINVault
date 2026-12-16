add_executable(TestingExecutable
    test.cpp
    test_secure_buffer.cpp
    test_key_wrap.cpp
    test_file_key.cpp
    test_integrity.cpp
    test_merkle_tree.cpp
    test_chunk_cipher.cpp
    test_secretstream.cpp
)

target_link_libraries(TestingExecutable PRIVATE vault_crypto)
if(WIN32)
    add_custom_command(TARGET TestingExecutable POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE_DIR:unofficial-sodium::sodium>/../bin/libsodium.dll"
        "$<TARGET_FILE_DIR:TestingExecutable>")
endif()
add_test(NAME OWINVTest COMMAND TestingExecutable)
