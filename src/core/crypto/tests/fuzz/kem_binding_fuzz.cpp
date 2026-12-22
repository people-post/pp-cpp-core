// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a KEM key binding from outside, as directory rows and
// cards carry it (VerifyKemBinding, and ReceiveKemBinding below it). The input is one JSON object with the fields the
// pp-specs kem_binding vectors' cases have: account_id, signing_public_key_b64, kem_public_key_b64, kem_binding_b64.

#include "core/crypto/KemKeyBinding.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const auto object = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!object) {
    return 0;
  }
  const std::string account_id = object->getString("account_id").value_or("");
  const std::string signing = object->getString("signing_public_key_b64").value_or("");
  const std::string kem = object->getString("kem_public_key_b64").value_or("");
  const std::string binding = object->getString("kem_binding_b64").value_or("");

  const pp::core::SignedReceipt receipt = pp::core::ReceiveKemBinding(signing, kem, binding);
  const auto verified = pp::core::VerifyKemBinding(account_id, signing, kem, binding);
  // Verifying is receiving and then naming the account: it never takes what receiving refused.
  if (verified && !receipt.accepted()) {
    std::abort();
  }
  return 0;
}
