#pragma once

#include <openwinvault/crypto/types.hpp>
FileKey derive_file_key(const MasterKey& master_key, const FileId& file_id);
