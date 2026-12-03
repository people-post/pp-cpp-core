#pragma once

#include "core/crypto/CryptoTypes.h"
#include "crypto/SodiumUtil.h"

#include "core/types/CommonNames.h"

namespace pp::core {

// pp-cpp-crypto's libsodium helpers, spelled in pp::core (capability-repos P2: the base keeps no copy).
using ::pp::crypto::Base64Decode;
using ::pp::crypto::Base64Encode;
using ::pp::crypto::Base64UrlDecode;
using ::pp::crypto::Base64UrlEncode;
using ::pp::crypto::Blake2b256;
using ::pp::crypto::BytesToHex;
using ::pp::crypto::EnsureSodiumInit;
using ::pp::crypto::HexToBytes;

} // namespace pp::core
