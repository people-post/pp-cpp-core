#include "lib/net/certificate/ProviderReceipt.h"

#include "lib/net/certificate/RelayOwnership.h"
#include "lib/people/OwnedRelays.h"

#include "foundation/crypto/CryptoUtil.h"
#include "foundation/crypto/MlDsa.h"
#include "foundation/crypto/SignedBytes.h"
#include "foundation/crypto/SignedReceive.h"
#include "foundation/crypto/TypedBlob.h"
#include "foundation/error/AppError.h"

#include <sodium.h>

#include <algorithm>
#include <utility>

namespace pbr {

namespace {

using pp::BlobKind;
using pp::common::Array;

constexpr uint8_t kSignerProviderByte = 1;
constexpr uint8_t kSignerRelayByte = 2;
constexpr SignedVersions kVersions{.floor = kProviderReceiptVersion, .current = kProviderReceiptVersion};

/** 1 to 16 names, each a service name, strictly ascending by bytes (std::string compares bytes). */
Roe<void> CheckServiceList(const std::vector<std::string>& services) {
  if (services.empty() || services.size() > kMaxReceiptServices) {
    return Error("a services list holds 1 to 16 names");
  }
  for (size_t i = 0; i < services.size(); ++i) {
    if (!IsReceiptServiceName(services[i])) {
      return Error("a service name is 1 to 32 bytes of [a-z0-9-]");
    }
    if (i > 0 && !(services[i - 1] < services[i])) {
      return Error("the services are not strictly ascending");
    }
  }
  return {};
}

std::string ReceiptIdHexOf(const ProviderReceiptId& id) {
  return BytesToHex(ByteVector(id.begin(), id.end()));
}

std::optional<ProviderReceiptId> ParseReceiptId(const std::string& hex) {
  if (hex.size() != 2 * kProviderReceiptIdBytes || !std::all_of(hex.begin(), hex.end(), [](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
      })) {
    return std::nullopt;
  }
  const auto bytes = HexToBytes(hex);
  if (!bytes || bytes->size() != kProviderReceiptIdBytes) {
    return std::nullopt;
  }
  ProviderReceiptId id{};
  std::copy(bytes->begin(), bytes->end(), id.begin());
  return id;
}

void WriteSigner(SignedBytesWriter& out, const ProviderReceiptSigner& signer) {
  if (signer.IsProvider()) {
    out.U8(kSignerProviderByte);
  } else {
    out.U8(kSignerRelayByte).Raw(signer.relay.raw());
  }
}

/** The fields a receipt and a revoke share: provider, signer, account_id, ext_b64, signature. */
struct CommonFields {
  std::string provider;
  ProviderReceiptSigner signer;
  std::string account_id;
  pp::ExtArea ext;
  std::string signature;
};

Roe<CommonFields> ReadCommonFields(const Object& json) {
  CommonFields fields;
  fields.provider = json.getString("provider").value_or("");
  fields.account_id = json.getString("account_id").value_or("");
  if (!IsProviderRecordId(fields.provider) || !IsProviderRecordId(fields.account_id)) {
    return Error("provider and account_id are 1 to 256 bytes of text");
  }
  const auto signer = ProviderReceiptSigner::Parse(json.getString("signer").value_or(""));
  if (!signer) {
    return Error("signer is neither \"provider\" nor a relay id");
  }
  fields.signer = *signer;
  auto ext = ReadExtB64(json);
  if (!ext) {
    return Error("ext_b64: " + ext.error().message);
  }
  fields.ext = std::move(ext.value());
  fields.signature = json.getString("signature").value_or("");
  if (fields.signature.empty()) {
    return Error("no signature");
  }
  return fields;
}

/** Step 2 for a receipt: every field present and in bounds. */
Roe<void> ParseReceiptFields(const Object& json, ProviderReceipt& receipt) {
  auto common = ReadCommonFields(json);
  if (!common) {
    return common.error();
  }
  receipt.provider = std::move(common->provider);
  receipt.signer = common->signer;
  receipt.account_id = std::move(common->account_id);
  receipt.ext = std::move(common->ext);
  receipt.signature = std::move(common->signature);
  if (const auto all = json.getString("services")) {
    if (*all != kReceiptAllServices) {
      return Error("services is \"all\" or a list");
    }
  } else if (const Array* names = json.getArray("services")) {
    for (const pp::common::Value& name : names->elements) {
      const auto text = pp::common::asString(name);
      if (!text) {
        return Error("a service name is not a string");
      }
      receipt.services.push_back(*text);
    }
    if (auto list = CheckServiceList(receipt.services); !list) {
      return list.error();
    }
  } else {
    return Error("no services");
  }
  const auto id = ParseReceiptId(json.getString("receipt_id").value_or(""));
  if (!id) {
    return Error("receipt_id is not 32 lowercase hex digits");
  }
  receipt.receipt_id = *id;
  const auto issued = json.getIf<int64_t>("issued_at");
  const auto expires = json.getIf<int64_t>("expires_at");
  if (!issued || !expires) {
    return Error("issued_at and expires_at are integers");
  }
  receipt.issued_at = *issued;
  receipt.expires_at = *expires;
  return {};
}

/** Step 2 for a revoke. */
Roe<void> ParseRevokeFields(const Object& json, ProviderReceiptRevoke& revoke) {
  auto common = ReadCommonFields(json);
  if (!common) {
    return common.error();
  }
  revoke.provider = std::move(common->provider);
  revoke.signer = common->signer;
  revoke.account_id = std::move(common->account_id);
  revoke.ext = std::move(common->ext);
  revoke.signature = std::move(common->signature);
  const auto at = json.getIf<int64_t>("revoked_at");
  if (!at) {
    return Error("revoked_at is an integer");
  }
  revoke.revoked_at = *at;
  return {};
}

/** Steps 1–3 with no key: the version, the fields (`parse`), the signature's algorithm id. */
template <typename Record>
Roe<Record> FromJson(const Object& json, const char* version_key, const std::string& what,
                     Roe<void> (*parse)(const Object&, Record&)) {
  const std::optional<int64_t> version = OutsideVersionOfJson(json, version_key);
  if (!version || *version < kProviderReceiptVersion) {
    return Error(what + " made by an older app (no " + version_key + " 1)");
  }
  if (*version > kProviderReceiptVersion) {
    return AppError::NewerFormat(what + " version " + std::to_string(*version) + ": made by a newer app");
  }
  Record record;
  if (auto parsed = parse(json, record); !parsed) {
    return Error("Invalid " + what + ": " + parsed.error().message);
  }
  if (const TypedRead signature = ReadTypedBlobB64(BlobKind::kSignature, record.signature, what + " signature");
      !signature.ok()) {
    return signature.ToError();
  }
  return record;
}

/**
 * The highest-`sequence` certificate held for `relay`, if it has not expired at `now_ms`; null when none is held or it
 * has expired. Never a lower one: the sequence held is never lowered (SIGNED_FORMATS § 3.2), so a signing key the
 * operators rotated out (perhaps stolen) does not come back when its successor's certificate expires.
 */
const RelayCertificate* HighestCertificate(const ProviderAuthority& authority, const RelayId& relay,
                                           const int64_t now_ms) {
  const RelayCertificate* highest = nullptr;
  for (const RelayCertificate& certificate : authority.certificates) {
    if (certificate.relay_id == relay && (highest == nullptr || certificate.body.sequence > highest->body.sequence)) {
      highest = &certificate;
    }
  }
  if (highest != nullptr && highest->body.expires_at != 0 && highest->body.expires_at <= now_ms) {
    return nullptr;
  }
  return highest;
}

/**
 * Steps 4 and 5: `provider` is the authority's, and the key of `signer` (the provider's own, whose hash is its id, or
 * the signing key of the highest certificate of a relay the provider owns both ways).
 */
Roe<TypedRead> ResolveSigner(const std::string& provider, const ProviderReceiptSigner& signer,
                             const ProviderAuthority& authority, const int64_t now_ms) {
  if (provider != authority.provider) {
    return Error("another provider's");
  }
  if (signer.IsProvider()) {
    if (authority.signing_key_b64.empty()) {
      return Error("the provider's key is not held");
    }
    TypedRead key = ReadTypedBlobB64(BlobKind::kSignaturePublicKey, authority.signing_key_b64, "provider key");
    if (!key.ok()) {
      return Error("the provider's key does not read: " + key.detail);
    }
    const auto id = AccountIdFromMlDsaPublicKey(key.raw);
    if (!id || *id != provider) {
      return Error("the key held is not the provider's (its hash is not the provider id)");
    }
    return key;
  }
  const RelayCertificate* certificate = HighestCertificate(authority, signer.relay, now_ms);
  if (certificate == nullptr) {
    return Error("no certificate held for the signing relay " + signer.relay.ToString() +
                 ", or its highest has expired");
  }
  if (!OwnsRelayBothWays(provider, authority.owned_relays, *certificate)) {
    return Error("the provider does not own the signing relay both ways (owned_relays and the certificate's owner)");
  }
  TypedRead key = ReadTypedBlob(BlobKind::kSignaturePublicKey, certificate->body.signing_key, "relay signing key");
  if (!key.ok()) {
    return Error("the relay's signing key does not read: " + key.detail);
  }
  return key;
}

/** ReceiveSigned's verdict as the service answers it; `refusal` for a malformed or forged one. */
ProviderReceiptCheck FromReceipt(const SignedReceipt& receipt, const ProviderReceiptVerdict refusal) {
  switch (receipt.verdict) {
    case SignedVerdict::Accepted:
      return {.verdict = ProviderReceiptVerdict::Accepted};
    case SignedVerdict::Older:
      return {.verdict = ProviderReceiptVerdict::ClientUpgradeRequired, .detail = receipt.detail};
    case SignedVerdict::NeedsUpdate:
      return {.verdict = ProviderReceiptVerdict::RelayUpgradeRequired, .detail = receipt.detail};
    case SignedVerdict::Malformed:
    case SignedVerdict::Forged:
      break;
  }
  return {.verdict = refusal, .detail = receipt.detail};
}

ProviderReceiptCheck Refuse(const ProviderReceiptVerdict verdict, std::string detail) {
  return {.verdict = verdict, .detail = std::move(detail)};
}

/** Whether `key` (typed, base64) and `other` (typed, base64) are the same key: compared as bytes. */
bool SameTypedKey(const std::string& key_b64, const std::string& other_b64) {
  const auto key = Base64Decode(key_b64);
  const auto other = Base64Decode(other_b64);
  return key && other && !key->empty() && *key == *other;
}

/** Step 11: the request is the account's, by its key or a device key on its newest card. */
ProviderReceiptCheck CheckRequester(const ProviderReceipt& receipt, const ReceiptRequester& requester,
                                    const int64_t now_ms) {
  if (requester.account_id != receipt.account_id) {
    return Refuse(ProviderReceiptVerdict::InvalidReceipt, "the receipt is another account's");
  }
  const TypedRead key = ReadTypedBlobB64(BlobKind::kSignaturePublicKey, requester.signing_key_b64, "request key");
  if (!key.ok()) {
    return Refuse(ProviderReceiptVerdict::InvalidReceipt, "the request's key does not read: " + key.detail);
  }
  if (const auto id = AccountIdFromMlDsaPublicKey(key.raw); id && *id == receipt.account_id) {
    return {.verdict = ProviderReceiptVerdict::Accepted};
  }
  // A device key: the account's newest card must list it.
  if (!requester.account_card) {
    return Refuse(ProviderReceiptVerdict::AccountCardMismatch,
                  "not the account key, and no card of the account is held to list a device");
  }
  const AccountCard& card = *requester.account_card;
  if (auto verified = VerifyAccountCard(card, now_ms); !verified) {
    return Refuse(ProviderReceiptVerdict::InvalidAccountCard, "the account card: " + verified.error().message);
  }
  if (card.keys.account_id != receipt.account_id) {
    return Refuse(ProviderReceiptVerdict::AccountCardMismatch, "the card is another account's");
  }
  const auto device = std::find_if(card.devices.begin(), card.devices.end(), [&](const AccountCardDevice& entry) {
    return SameTypedKey(entry.signing_public_key_b64, requester.signing_key_b64);
  });
  if (device == card.devices.end()) {
    return Refuse(ProviderReceiptVerdict::AccountCardMismatch,
                  "the signing device is not on the account's newest card");
  }
  if (!requester.amp_peer_id.empty() && device->peer_id != requester.amp_peer_id) {
    return Refuse(ProviderReceiptVerdict::AccountCardMismatch, "over Amp from another PeerId than the device's");
  }
  return {.verdict = ProviderReceiptVerdict::Accepted};
}

} // namespace

bool IsReceiptServiceName(const std::string_view name) {
  return !name.empty() && name.size() <= kMaxReceiptServiceNameBytes &&
         std::all_of(name.begin(), name.end(),
                     [](const char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; });
}

std::string ProviderReceiptSigner::ToString() const {
  return IsProvider() ? std::string(kReceiptProviderSigner) : relay.ToString();
}

std::optional<ProviderReceiptSigner> ProviderReceiptSigner::Parse(const std::string_view text) {
  if (text == kReceiptProviderSigner) {
    return ProviderReceiptSigner{};
  }
  const auto relay = RelayId::Parse(text);
  if (!relay || relay->empty()) {
    return std::nullopt;
  }
  return ProviderReceiptSigner{.relay = *relay};
}

bool ProviderReceipt::Covers(const std::string_view service) const {
  return services.empty() || std::find(services.begin(), services.end(), service) != services.end();
}

std::string ProviderReceipt::ReceiptIdHex() const {
  return ReceiptIdHexOf(receipt_id);
}

std::string_view ProviderReceiptVerdictName(const ProviderReceiptVerdict verdict) {
  switch (verdict) {
    case ProviderReceiptVerdict::Accepted:
      return "accepted";
    case ProviderReceiptVerdict::ClientUpgradeRequired:
      return "client_upgrade_required";
    case ProviderReceiptVerdict::RelayUpgradeRequired:
      return "relay_upgrade_required";
    case ProviderReceiptVerdict::InvalidReceipt:
      return "invalid_receipt";
    case ProviderReceiptVerdict::ReceiptExpired:
      return "receipt_expired";
    case ProviderReceiptVerdict::ReceiptRequired:
      return "receipt_required";
    case ProviderReceiptVerdict::ReceiptRevoked:
      return "receipt_revoked";
    case ProviderReceiptVerdict::InvalidAccountCard:
      return "invalid_account_card";
    case ProviderReceiptVerdict::AccountCardMismatch:
      return "account_card_mismatch";
    case ProviderReceiptVerdict::InvalidRevoke:
      return "invalid_revoke";
  }
  return "invalid_receipt";
}

int ProviderReceiptVerdictStatus(const ProviderReceiptVerdict verdict) {
  switch (verdict) {
    case ProviderReceiptVerdict::Accepted:
      return 200;
    case ProviderReceiptVerdict::ClientUpgradeRequired:
      return 426;
    case ProviderReceiptVerdict::InvalidReceipt:
    case ProviderReceiptVerdict::ReceiptExpired:
      return 401;
    case ProviderReceiptVerdict::ReceiptRequired:
    case ProviderReceiptVerdict::ReceiptRevoked:
      return 403;
    case ProviderReceiptVerdict::RelayUpgradeRequired:
    case ProviderReceiptVerdict::InvalidAccountCard:
    case ProviderReceiptVerdict::AccountCardMismatch:
    case ProviderReceiptVerdict::InvalidRevoke:
      return 400;
  }
  return 400;
}

Roe<ProviderAuthority> ProviderAuthorityFromCard(const AccountCard& card, std::vector<RelayCertificate> certificates,
                                                 const int64_t now_ms) {
  if (auto verified = VerifyAccountCard(card, now_ms); !verified) {
    return verified.error();
  }
  auto owned = ReadOwnedRelays(card.ext);
  if (!owned) {
    return owned.error();
  }
  return ProviderAuthority{.provider = card.keys.account_id,
                           .signing_key_b64 = card.keys.signing_public_key_b64,
                           .owned_relays = std::move(owned.value()),
                           .certificates = std::move(certificates)};
}

Roe<ProviderReceipt> ProviderReceiptFromJson(const Object& json) {
  return FromJson<ProviderReceipt>(json, kProviderReceiptVersionKey, "provider receipt", &ParseReceiptFields);
}

Roe<ProviderReceiptRevoke> ProviderReceiptRevokeFromJson(const Object& json) {
  return FromJson<ProviderReceiptRevoke>(json, kProviderReceiptRevokeVersionKey, "provider receipt revoke",
                                         &ParseRevokeFields);
}

Object ProviderReceiptToJson(const ProviderReceipt& receipt) {
  Object json;
  json.set(kProviderReceiptVersionKey, int64_t{kProviderReceiptVersion});
  json.set("provider", receipt.provider);
  json.set("signer", receipt.signer.ToString());
  json.set("account_id", receipt.account_id);
  if (receipt.services.empty()) {
    json.set("services", std::string(kReceiptAllServices));
  } else {
    std::vector<pp::common::Value> names;
    for (const std::string& name : receipt.services) {
      names.emplace_back(name);
    }
    json.set("services", pp::common::makeArray(std::move(names)));
  }
  json.set("receipt_id", receipt.ReceiptIdHex());
  json.set("issued_at", receipt.issued_at);
  json.set("expires_at", receipt.expires_at);
  WriteExtB64(json, receipt.ext);
  json.set("signature", receipt.signature);
  return json;
}

Object ProviderReceiptRevokeToJson(const ProviderReceiptRevoke& revoke) {
  Object json;
  json.set(kProviderReceiptRevokeVersionKey, int64_t{kProviderReceiptVersion});
  json.set("provider", revoke.provider);
  json.set("signer", revoke.signer.ToString());
  json.set("account_id", revoke.account_id);
  json.set("revoked_at", revoke.revoked_at);
  WriteExtB64(json, revoke.ext);
  json.set("signature", revoke.signature);
  return json;
}

ByteVector ProviderReceiptSignedBytes(const ProviderReceipt& receipt) {
  SignedBytesWriter out(kProviderReceiptDomain, kProviderReceiptVersion);
  out.Utf8(receipt.provider);
  WriteSigner(out, receipt.signer);
  out.Utf8(receipt.account_id).U8(static_cast<uint8_t>(receipt.services.size()));
  for (const std::string& name : receipt.services) {
    out.Utf8(name);
  }
  return out.Raw(receipt.receipt_id).I64(receipt.issued_at).I64(receipt.expires_at).Finish(receipt.ext);
}

ByteVector ProviderReceiptRevokeSignedBytes(const ProviderReceiptRevoke& revoke) {
  SignedBytesWriter out(kProviderReceiptRevokeDomain, kProviderReceiptVersion);
  out.Utf8(revoke.provider);
  WriteSigner(out, revoke.signer);
  return out.Utf8(revoke.account_id).I64(revoke.revoked_at).Finish(revoke.ext);
}

ProviderReceiptCheck ReceiveProviderReceipt(const Object& json, const ProviderAuthority& authority,
                                            const int64_t now_ms, ProviderReceipt* received) {
  ProviderReceipt receipt;
  TypedRead signature;
  const SignedReceipt read = ReceiveSigned({
      .what = "provider receipt",
      .outside_version = OutsideVersionOfJson(json, kProviderReceiptVersionKey),
      .versions = kVersions,
      // 2. Every field present and in bounds.
      .parse = [&]() { return ParseReceiptFields(json, receipt); },
      // 3. The signature's algorithm.
      .algorithms = [&]() -> Roe<void> {
        signature = ReadTypedBlobB64(BlobKind::kSignature, receipt.signature, "provider receipt signature");
        return signature.ok() ? Roe<void>{} : Roe<void>(signature.ToError());
      },
      // 4–6. The provider, the signer, the signature.
      .verify = [&]() -> Roe<void> {
        auto key = ResolveSigner(receipt.provider, receipt.signer, authority, now_ms);
        if (!key) {
          return key.error();
        }
        return VerifyTyped(*key, ProviderReceiptSignedBytes(receipt), signature);
      },
      // 7. An unknown critical entry (none is understood).
      .ext = &receipt.ext,
  });
  if (!read.accepted()) {
    return FromReceipt(read, ProviderReceiptVerdict::InvalidReceipt);
  }
  // 8. The time.
  const bool ordered = receipt.expires_at > receipt.issued_at;
  const uint64_t lifetime = static_cast<uint64_t>(receipt.expires_at) - static_cast<uint64_t>(receipt.issued_at);
  if (!ordered || lifetime > static_cast<uint64_t>(kProviderReceiptMaxLifetimeMs)) {
    return Refuse(ProviderReceiptVerdict::InvalidReceipt, "a lifetime outside 0 to 30 days");
  }
  if (receipt.issued_at > now_ms + kProviderReceiptClockSkewMs) {
    return Refuse(ProviderReceiptVerdict::InvalidReceipt, "issued more than 5 minutes ahead of this clock");
  }
  if (now_ms >= receipt.expires_at) {
    return Refuse(ProviderReceiptVerdict::ReceiptExpired, "expired");
  }
  if (received != nullptr) {
    *received = std::move(receipt);
  }
  return {.verdict = ProviderReceiptVerdict::Accepted};
}

ProviderReceiptCheck CheckReceiptForRequest(const ProviderReceipt& receipt, const std::string_view service,
                                            const ReceiptRequester& requester,
                                            const std::span<const ProviderReceiptRevoke> revokes,
                                            const int64_t now_ms) {
  if (now_ms >= receipt.expires_at) {
    return Refuse(ProviderReceiptVerdict::ReceiptExpired, "expired");
  }
  // 9. The service.
  if (!receipt.Covers(service)) {
    return Refuse(ProviderReceiptVerdict::ReceiptRequired, "the receipt does not name " + std::string(service));
  }
  // 10. Revoked: the newest revoke held for (provider, account).
  for (const ProviderReceiptRevoke& revoke : revokes) {
    if (revoke.provider == receipt.provider && revoke.account_id == receipt.account_id &&
        revoke.revoked_at >= receipt.issued_at) {
      return Refuse(ProviderReceiptVerdict::ReceiptRevoked, "the provider revoked the account");
    }
  }
  // 11. The account.
  return CheckRequester(receipt, requester, now_ms);
}

ProviderReceiptCheck VerifyProviderReceipt(const Object& json, const std::string_view service,
                                           const ProviderAuthority& authority, const ReceiptRequester& requester,
                                           const std::span<const ProviderReceiptRevoke> revokes, const int64_t now_ms,
                                           ProviderReceipt* received) {
  ProviderReceipt receipt;
  if (ProviderReceiptCheck check = ReceiveProviderReceipt(json, authority, now_ms, &receipt); !check.accepted()) {
    return check;
  }
  ProviderReceiptCheck check = CheckReceiptForRequest(receipt, service, requester, revokes, now_ms);
  if (check.accepted() && received != nullptr) {
    *received = std::move(receipt);
  }
  return check;
}

ProviderReceiptCheck ReceiveProviderReceiptRevoke(const Object& json, const ProviderAuthority& authority,
                                                  const int64_t now_ms, ProviderReceiptRevoke* received) {
  ProviderReceiptRevoke revoke;
  TypedRead signature;
  const SignedReceipt read = ReceiveSigned({
      .what = "provider receipt revoke",
      .outside_version = OutsideVersionOfJson(json, kProviderReceiptRevokeVersionKey),
      .versions = kVersions,
      .parse = [&]() { return ParseRevokeFields(json, revoke); },
      .algorithms = [&]() -> Roe<void> {
        signature = ReadTypedBlobB64(BlobKind::kSignature, revoke.signature, "provider receipt revoke signature");
        return signature.ok() ? Roe<void>{} : Roe<void>(signature.ToError());
      },
      .verify = [&]() -> Roe<void> {
        auto key = ResolveSigner(revoke.provider, revoke.signer, authority, now_ms);
        if (!key) {
          return key.error();
        }
        return VerifyTyped(*key, ProviderReceiptRevokeSignedBytes(revoke), signature);
      },
      .ext = &revoke.ext,
  });
  if (!read.accepted()) {
    return FromReceipt(read, ProviderReceiptVerdict::InvalidRevoke);
  }
  if (revoke.revoked_at > now_ms + kProviderReceiptClockSkewMs) {
    return Refuse(ProviderReceiptVerdict::InvalidRevoke, "revoked more than 5 minutes ahead of this clock");
  }
  if (revoke.account_id == revoke.provider) {
    return Refuse(ProviderReceiptVerdict::InvalidRevoke, "it revokes the provider's own account");
  }
  if (received != nullptr) {
    *received = std::move(revoke);
  }
  return {.verdict = ProviderReceiptVerdict::Accepted};
}

bool KeepProviderReceiptRevoke(std::vector<ProviderReceiptRevoke>& held, const ProviderReceiptRevoke& revoke,
                               const int64_t now_ms) {
  const auto lapsed = [now_ms](const ProviderReceiptRevoke& r) {
    return r.revoked_at <= now_ms - kProviderReceiptMaxLifetimeMs;
  };
  const size_t before = held.size();
  held.erase(std::remove_if(held.begin(), held.end(), lapsed), held.end());
  bool changed = held.size() != before;
  if (lapsed(revoke)) {
    return changed;
  }
  const auto same = std::find_if(held.begin(), held.end(), [&](const ProviderReceiptRevoke& r) {
    return r.provider == revoke.provider && r.account_id == revoke.account_id;
  });
  if (same == held.end()) {
    held.push_back(revoke);
    return true;
  }
  if (revoke.revoked_at > same->revoked_at) {
    *same = revoke;
    return true;
  }
  return changed;
}

Roe<ProviderReceipt> IssueProviderReceipt(ProviderReceiptTerms terms, const ProviderBytesSigner& sign) {
  if (!IsProviderRecordId(terms.provider) || !IsProviderRecordId(terms.account_id)) {
    return Error("A provider receipt names a provider and an account of 1 to 256 bytes");
  }
  std::sort(terms.services.begin(), terms.services.end());
  if (!terms.services.empty()) {
    if (auto list = CheckServiceList(terms.services); !list) {
      return Error("A provider receipt's services: " + list.error().message);
    }
  }
  if (terms.issued_at <= 0 || terms.lifetime_ms <= 0 || terms.lifetime_ms > kProviderReceiptMaxLifetimeMs) {
    return Error("A provider receipt is issued now for at most 30 days");
  }
  ProviderReceiptId id{};
  if (terms.receipt_id) {
    id = *terms.receipt_id;
  } else {
    EnsureSodiumInit();
    randombytes_buf(id.data(), id.size());
  }
  ProviderReceipt receipt{.provider = std::move(terms.provider),
                          .signer = terms.signer,
                          .account_id = std::move(terms.account_id),
                          .services = std::move(terms.services),
                          .receipt_id = id,
                          .issued_at = terms.issued_at,
                          .expires_at = terms.issued_at + terms.lifetime_ms,
                          .ext = std::move(terms.ext)};
  return SignProviderReceipt(std::move(receipt), sign);
}

Roe<ProviderReceiptRevoke> IssueProviderReceiptRevoke(const std::string& provider, const ProviderReceiptSigner& signer,
                                                      const std::string& account_id, const int64_t revoked_at,
                                                      const ProviderBytesSigner& sign) {
  if (!IsProviderRecordId(provider) || !IsProviderRecordId(account_id)) {
    return Error("A provider receipt revoke names a provider and an account of 1 to 256 bytes");
  }
  if (account_id == provider) {
    return Error("A provider does not revoke its own account");
  }
  if (revoked_at <= 0) {
    return Error("A provider receipt revoke needs a time");
  }
  return SignProviderReceiptRevoke(
      ProviderReceiptRevoke{.provider = provider, .signer = signer, .account_id = account_id, .revoked_at = revoked_at},
      sign);
}

Roe<ProviderReceipt> SignProviderReceipt(ProviderReceipt receipt, const ProviderBytesSigner& sign) {
  auto signature = SignAsProvider(sign, ProviderReceiptSignedBytes(receipt));
  if (!signature) {
    return signature.error();
  }
  receipt.signature = std::move(signature.value());
  return receipt;
}

Roe<ProviderReceiptRevoke> SignProviderReceiptRevoke(ProviderReceiptRevoke revoke, const ProviderBytesSigner& sign) {
  auto signature = SignAsProvider(sign, ProviderReceiptRevokeSignedBytes(revoke));
  if (!signature) {
    return signature.error();
  }
  revoke.signature = std::move(signature.value());
  return revoke;
}

bool ProviderReceiptDueForRenewal(const ProviderReceipt& receipt, const int64_t now_ms) {
  return receipt.expires_at - kProviderReceiptRenewBeforeMs <= now_ms;
}

} // namespace pbr
