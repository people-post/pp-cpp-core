// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a provider receipt or revoke from outside, as a serving
// node reads one riding a request (ReceiveProviderReceipt, ReceiveProviderReceiptRevoke, and the readers below them).
// The input is one JSON object: the provider's side (`provider`, `signing_key_b64`, `owned_relays`, `certificate_b64`
// with `certificate_relay_id`, `now_ms`) and `receipt` or `revoke`, so a seed made from pp-specs' provider_receipt
// vectors passes the signature. A receipt or revoke that reads writes back to JSON that reads the same.

#include "core/net/certificate/ProviderReceipt.h"

#include "core/net/certificate/RelayCertificate.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

namespace {

using pp::common::DumpJson;
using pp::common::Object;

template <typename FromJson, typename ToJson>
void CheckRoundTrip(const Object& record, FromJson from_json, ToJson to_json) {
  const auto read = from_json(record);
  if (!read) {
    return;
  }
  const Object once = to_json(read.value());
  const auto again = from_json(once);
  if (!again || DumpJson(to_json(again.value())) != DumpJson(once)) {
    std::abort();
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const auto frame = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!frame) {
    return 0;
  }
  const int64_t now_ms = frame->getOrDefault<int64_t>("now_ms", 0);
  ProviderAuthority authority;
  authority.provider = frame->getString("provider").value_or("");
  authority.signing_key_b64 = frame->getString("signing_key_b64").value_or("");
  if (const auto* owned = frame->getArray("owned_relays")) {
    for (const auto& value : owned->elements) {
      if (const auto text = pp::common::asString(value)) {
        if (const auto relay = RelayId::Parse(*text)) {
          authority.owned_relays.push_back(*relay);
        }
      }
    }
  }
  if (const auto certificate_relay = RelayId::Parse(frame->getString("certificate_relay_id").value_or(""))) {
    RelayCertificateCheck check = ReceiveRelayCertificateB64(frame->getString("certificate_b64").value_or(""),
                                                             *certificate_relay, now_ms, kRelayCertificateVersion2);
    if (check.accepted()) {
      authority.certificates.push_back(std::move(*check.certificate));
    }
  }

  if (const Object* receipt = frame->getObject("receipt")) {
    (void)ReceiveProviderReceipt(*receipt, authority, now_ms);
    CheckRoundTrip(*receipt, ProviderReceiptFromJson, ProviderReceiptToJson);
  }
  if (const Object* revoke = frame->getObject("revoke")) {
    (void)ReceiveProviderReceiptRevoke(*revoke, authority, now_ms);
    CheckRoundTrip(*revoke, ProviderReceiptRevokeFromJson, ProviderReceiptRevokeToJson);
  }
  if (const auto signer = ProviderReceiptSigner::Parse(frame->getString("signer").value_or(""))) {
    if (ProviderReceiptSigner::Parse(signer->ToString()) != signer) {
      std::abort();
    }
  }
  return 0;
}
