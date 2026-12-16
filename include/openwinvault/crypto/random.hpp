#pragma once

#include <openwinvault/crypto/types.hpp>

void make_salt(Salt& salt);

Nonce make_nonce();
FileId make_file_id();
