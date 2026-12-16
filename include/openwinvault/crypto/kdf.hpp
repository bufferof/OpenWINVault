#pragma once

#include <openwinvault/crypto/types.hpp>
#include <string_view>
Key generate_key(std::string_view password, const Salt& saltValue);
