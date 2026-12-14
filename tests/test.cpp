#include <openwinvault/crypto/init.hpp>
#include <openwinvault/crypto/secretstream.hpp>
#include <sodium.h>
#include <Windows.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
namespace fs = std::filesystem;
using Stream = openwinvault::crypto::SecretStream;
void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
void put(const fs::path& p, const std::string& s) {
    std::ofstream out(p, std::ios::binary); out.write(s.data(), s.size()); out.close();
    check(bool(out), "fixture write failed");
}
std::string get(const fs::path& p) {
    std::ifstream in(p, std::ios::binary); check(bool(in), "fixture read failed");
    return {std::istreambuf_iterator<char>(in), {}};
}
void no_staging(const fs::path& dir) {
    for (const auto& entry : fs::directory_iterator(dir))
        check(entry.path().filename().string().find(".owv-export-") != 0, "plaintext staging file leaked");
}
struct TestDir {
    fs::path path;
    TestDir() {
        unsigned char random[16]; char hex[33]; randombytes_buf(random, sizeof random);
        sodium_bin2hex(hex, sizeof hex, random, sizeof random);
        path = fs::temp_directory_path() / (std::string("owv-tests-") + hex);
        check(fs::create_directory(path), "test directory creation failed");
    }
    ~TestDir() { std::error_code ec; fs::remove_all(path, ec); }
};
int main() {
    try {
        openwinvault::crypto::init(); TestDir dir;
        auto input=dir.path/"input", encrypted=dir.path/"encrypted", output=dir.path/"output";
        Stream::Key key{}, wrong{}; randombytes_buf(key.data(),key.size()); wrong=key; wrong[0]^=1;
        for (size_t size : {0,1,65535,65536,65537,131072}) {
            std::string plain(size,'\0'); for(size_t i=0;i<size;++i) plain[i]=static_cast<char>(i%251);
            put(input,plain); Stream::encrypt_file(input,encrypted,key); put(output,"KEEP");
            Stream::decrypt_file(encrypted,output,key); check(get(output)==plain,"roundtrip failed");
            no_staging(dir.path);
        }
        const auto valid=get(encrypted);
        auto failure=[&](const std::string& ciphertext,const Stream::Key& supplied){
            put(encrypted,ciphertext);
            for(bool existing : {true,false}) {
                if(existing) put(output,"KEEP"); else fs::remove(output);
                bool rejected=false;
                try {Stream::decrypt_file(encrypted,output,supplied);} catch(const std::exception&) {rejected=true;}
                check(rejected,"invalid input accepted");
                if(existing) check(get(output)=="KEEP","existing output damaged");
                else check(!fs::exists(output),"failed export published output");
                no_staging(dir.path);
            }
        };
        failure(valid,wrong);
        failure(valid.substr(0,10),key);
        failure(valid.substr(0,valid.size()-1),key);
        auto tampered=valid; tampered[24+65536+17+100]^=1; failure(tampered,key);
        failure(valid+"trailing",key);
        put(encrypted,valid); put(output,"KEEP");
        HANDLE lock=CreateFileW(output.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr);
        check(lock!=INVALID_HANDLE_VALUE,"cannot lock output"); bool failed=false;
        try {Stream::decrypt_file(encrypted,output,key);} catch(const std::exception&) {failed=true;}
        CloseHandle(lock); check(failed,"locked output replacement should fail");
        check(get(output)=="KEEP","replacement failure damaged output"); no_staging(dir.path);
        Stream::decrypt_file(encrypted,encrypted,key);
        check(get(encrypted)==get(input),"in-place export failed"); no_staging(dir.path);
        std::cout<<"PASS: boundary roundtrips, wrong key, invalid header, truncation, late tampering, trailing data, replacement failure, cleanup, in-place export\n";
        return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
