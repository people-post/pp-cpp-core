#include "core/net/certificate/RelayOwnership.h"

#include "core/people/CardKeys.h"

#include "core/crypto/SignedBytes.h"
#include "core/crypto/TypedBlob.h"

#include <algorithm>
#include <utility>

namespace pp::core {

bool IsProviderRecordId(const std::string_view id) {
  return !id.empty() && id.size() <= kMaxProviderIdBytes && std::none_of(id.begin(), id.end(), [](const char c) {
    const auto u = static_cast<unsigned char>(c);
    return u < 0x20 || u == 0x7F;
  });
}

std::optional<std::string> RelayCertificateOwner(const RelayCertificate& certificate) {
  const pp::ExtArea::Entry* entry = certificate.body.ext.Find(kRelayOwnerEntryType);
  if (entry == nullptr) {
    return std::nullopt;
  }
  SignedBlobReader in(entry->value);
  std::string provider = in.Utf8();
  if (!in.Done() || !IsProviderRecordId(provider)) {
    return std::nullopt;
  }
  return provider;
}

Roe<pp::ExtArea> WithRelayOwner(const pp::ExtArea& ext, const std::string& provider) {
  if (!IsProviderRecordId(provider)) {
    return Error("owner: a provider id of 1 to 256 bytes of text");
  }
  std::vector<uint8_t> value;
  const uint64_t size = provider.size();
  for (int shift = 56; shift >= 0; shift -= 8) {
    value.push_back(static_cast<uint8_t>(size >> shift));
  }
  value.insert(value.end(), provider.begin(), provider.end());
  std::vector<pp::ExtArea::Entry> entries;
  for (const pp::ExtArea::Entry& entry : ext.entries()) {
    if (entry.type != kRelayOwnerEntryType) {
      entries.push_back(entry);
    }
  }
  entries.push_back({.type = kRelayOwnerEntryType, .value = std::move(value)});
  auto area = pp::ExtArea::FromEntries(std::move(entries));
  if (!area) {
    return Error("owner: the certificate's extension area is full");
  }
  return std::move(area.value());
}

bool OwnsRelayBothWays(const std::string& provider, const std::vector<RelayId>& owned_relays,
                       const RelayCertificate& certificate) {
  if (provider.empty() ||
      std::find(owned_relays.begin(), owned_relays.end(), certificate.relay_id) == owned_relays.end()) {
    return false;
  }
  const std::optional<std::string> owner = RelayCertificateOwner(certificate);
  return owner.has_value() && *owner == provider;
}

Roe<std::string> SignAsProvider(const ProviderBytesSigner& sign, const ByteVector& bytes) {
  if (!sign) {
    return Error("no signer");
  }
  auto signature = sign(bytes);
  if (!signature) {
    return signature.error();
  }
  // A typed signature is taken as it is; a raw one is typed.
  if (ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, *signature, "signature").ok()) {
    return std::move(signature.value());
  }
  return TypedSignatureB64(*signature);
}

} // namespace pp::core
