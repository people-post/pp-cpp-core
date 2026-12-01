#include "lib/net/certificate/NodeRelayRecords.h"

#include "foundation/crypto/CryptoUtil.h"
#include "foundation/crypto/MlDsa.h"
#include "foundation/crypto/SignedBytes.h"
#include "foundation/crypto/TypedBlob.h"
#include "foundation/error/AppError.h"

#include <limits>
#include <optional>
#include <utility>

namespace pbr {

namespace {

using pp::BlobKind;

constexpr SignedVersions kInviteVersions{.floor = kRelayInviteVersion, .current = kRelayInviteVersion};
constexpr SignedVersions kOfferVersions{.floor = kRelayOfferVersion, .current = kRelayOfferVersion};

/** The largest integer the JSON form carries (its integers are i64): offer integers above it are neither signed nor read. */
constexpr uint64_t kMaxJsonInteger = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());

/** A non-negative plain JSON integer: never a string (decimal or hex), a fraction or a negative. */
std::optional<uint64_t> JsonNonNegInteger(const Object& json, const std::string& key) {
  const std::optional<int64_t> value = json.getIf<int64_t>(key);
  if (!value || *value < 0) {
    return std::nullopt;
  }
  return static_cast<uint64_t>(*value);
}

/** `value` as a JSON integer when it fits; else kept as u64, which the JSON writer refuses and JsonNonNegInteger too. */
void SetJsonInteger(Object& json, const std::string& key, const uint64_t value) {
  if (value <= kMaxJsonInteger) {
    json.set(key, static_cast<int64_t>(value));
  } else {
    json.set(key, value);
  }
}

/** Step 1 for a record read without a key: missing or older is refused, newer is NewerFormat. */
Roe<void> CheckVersion(const Object& json, const char* key, const std::string& what) {
  const std::optional<int64_t> version = OutsideVersionOfJson(json, key);
  if (!version || *version < 1) {
    return Error(what + " made by an older app (no " + key + " 1)");
  }
  if (*version > 1) {
    return AppError::NewerFormat(what + " version " + std::to_string(*version) + ": made by a newer app");
  }
  return {};
}

Roe<void> ReadSignatureAlgorithm(const std::string& signature_b64, const std::string& what) {
  if (const TypedRead signature = ReadTypedBlobB64(BlobKind::kSignature, signature_b64, what); !signature.ok()) {
    return signature.ToError();
  }
  return {};
}

/** The provider's key, read (step 3), and checked to be the provider's: its hash is the provider id. */
Roe<void> ReadProviderKey(const std::string& provider_key_b64, TypedRead& key) {
  key = ReadTypedBlobB64(BlobKind::kSignaturePublicKey, provider_key_b64, "provider key");
  return key.ok() ? Roe<void>{} : Roe<void>(key.ToError());
}

Roe<void> VerifyByProvider(const TypedRead& key, const std::string& provider, const ByteVector& bytes,
                           const std::string& signature_b64) {
  const auto id = AccountIdFromMlDsaPublicKey(key.raw);
  if (!id || *id != provider) {
    return Error("the key is not the provider's");
  }
  const TypedRead signature = ReadTypedBlobB64(BlobKind::kSignature, signature_b64, "signature");
  if (!signature.ok()) {
    return signature.ToError();
  }
  return VerifyTyped(key, bytes, signature);
}

Roe<void> ParseInvite(const Object& json, RelayInvite& invite) {
  const auto relay = RelayId::Parse(json.getString("relay_id").value_or(""));
  invite.provider = json.getString("provider").value_or("");
  invite.invitee_account_id = json.getString("invitee_account_id").value_or("");
  const auto issued = json.getIf<int64_t>("issued_at");
  const auto expires = json.getIf<int64_t>("expires_at");
  invite.signature = json.getString("signature").value_or("");
  if (!relay || relay->empty() || !IsProviderRecordId(invite.provider) ||
      !IsProviderRecordId(invite.invitee_account_id) || !issued || !expires || invite.signature.empty()) {
    return Error("the invite's fields are malformed");
  }
  auto ext = ReadExtB64(json);
  if (!ext) {
    return Error("the invite's ext_b64: " + ext.error().message);
  }
  invite.relay_id = *relay;
  invite.issued_at = *issued;
  invite.expires_at = *expires;
  invite.ext = std::move(ext.value());
  return {};
}

std::optional<RelayOfferWho> WhoOf(const std::string& name) {
  if (name == "friends") {
    return RelayOfferWho::Friends;
  }
  if (name == "anyone") {
    return RelayOfferWho::Anyone;
  }
  return std::nullopt;
}

std::optional<RelayOfferPeriod> PeriodOf(const std::string& name) {
  if (name == "none") {
    return RelayOfferPeriod::None;
  }
  if (name == "month") {
    return RelayOfferPeriod::Month;
  }
  return std::nullopt;
}

Roe<void> ParseOffer(const Object& json, RelayOffer& offer) {
  const auto relay = RelayId::Parse(json.getString("relay_id").value_or(""));
  offer.provider = json.getString("provider").value_or("");
  const auto who = WhoOf(json.getString("who").value_or(""));
  const Object* limits = json.getObject("limits");
  const Object* price = json.getObject("price");
  const auto issued = json.getIf<int64_t>("issued_at");
  offer.signature = json.getString("signature").value_or("");
  if (!relay || relay->empty() || !IsProviderRecordId(offer.provider) || !who || limits == nullptr ||
      price == nullptr || !issued || offer.signature.empty()) {
    return Error("the offer's fields are malformed");
  }
  const auto retention = JsonNonNegInteger(*limits, "retention_days");
  const auto records = JsonNonNegInteger(*limits, "max_records");
  const auto bytes = JsonNonNegInteger(*limits, "max_bytes");
  const auto amount = JsonNonNegInteger(*price, "amount_minor");
  const auto period = PeriodOf(price->getString("period").value_or(""));
  offer.currency = price->getString("currency").value_or("");
  if (!retention || *retention > std::numeric_limits<uint32_t>::max() || !records || !bytes || !amount || !period ||
      !IsProviderRecordId(offer.currency)) {
    return Error("the offer's limits or price are malformed");
  }
  auto ext = ReadExtB64(json);
  if (!ext) {
    return Error("the offer's ext_b64: " + ext.error().message);
  }
  offer.relay_id = *relay;
  offer.who = *who;
  offer.retention_days = static_cast<uint32_t>(*retention);
  offer.max_records = *records;
  offer.max_bytes = *bytes;
  offer.price_minor = *amount;
  offer.period = *period;
  offer.issued_at = *issued;
  offer.ext = std::move(ext.value());
  return {};
}

} // namespace

Object RelayInviteToJson(const RelayInvite& invite) {
  Object json;
  json.set(kRelayInviteVersionKey, int64_t{kRelayInviteVersion});
  json.set("relay_id", invite.relay_id.ToString());
  json.set("provider", invite.provider);
  json.set("invitee_account_id", invite.invitee_account_id);
  json.set("issued_at", invite.issued_at);
  json.set("expires_at", invite.expires_at);
  WriteExtB64(json, invite.ext);
  json.set("signature", invite.signature);
  return json;
}

Roe<RelayInvite> RelayInviteFromJson(const Object& json) {
  if (auto version = CheckVersion(json, kRelayInviteVersionKey, "relay invite"); !version) {
    return version.error();
  }
  RelayInvite invite;
  if (auto parsed = ParseInvite(json, invite); !parsed) {
    return parsed.error();
  }
  if (auto algorithm = ReadSignatureAlgorithm(invite.signature, "relay invite signature"); !algorithm) {
    return algorithm.error();
  }
  return invite;
}

ByteVector RelayInviteSignedBytes(const RelayInvite& invite) {
  return SignedBytesWriter(kRelayInviteDomain, kRelayInviteVersion)
      .Raw(invite.relay_id.raw())
      .Utf8(invite.provider)
      .Utf8(invite.invitee_account_id)
      .I64(invite.issued_at)
      .I64(invite.expires_at)
      .Finish(invite.ext);
}

Roe<RelayInvite> SignRelayInvite(RelayInvite invite, const ProviderBytesSigner& sign) {
  auto signature = SignAsProvider(sign, RelayInviteSignedBytes(invite));
  if (!signature) {
    return signature.error();
  }
  invite.signature = std::move(signature.value());
  return invite;
}

SignedReceipt ReadSignedRelayInvite(const Object& json, const std::string& provider_key_b64, RelayInvite* received) {
  RelayInvite invite;
  TypedRead key;
  const SignedReceipt receipt = ReceiveSigned({
      .what = "relay invite",
      .outside_version = OutsideVersionOfJson(json, kRelayInviteVersionKey),
      .versions = kInviteVersions,
      .parse = [&]() { return ParseInvite(json, invite); },
      .algorithms = [&]() -> Roe<void> {
        if (auto algorithm = ReadSignatureAlgorithm(invite.signature, "relay invite signature"); !algorithm) {
          return algorithm;
        }
        return ReadProviderKey(provider_key_b64, key);
      },
      .verify =
          [&]() { return VerifyByProvider(key, invite.provider, RelayInviteSignedBytes(invite), invite.signature); },
      .ext = &invite.ext,
  });
  if (receipt.accepted() && received != nullptr) {
    *received = std::move(invite);
  }
  return receipt;
}

Roe<RelayInvite> ReceiveRelayInvite(const Object& json, const RelayId& relay_id, const std::string& owner,
                                    const std::string& invitee, const std::string& owner_key_b64,
                                    const int64_t revoked_at, const int64_t now_ms) {
  RelayInvite invite;
  if (const SignedReceipt read = ReadSignedRelayInvite(json, owner_key_b64, &invite); !read.accepted()) {
    return read.ToError();
  }
  if (invite.relay_id != relay_id) {
    return Error("the invite is for another relay");
  }
  if (invite.provider != owner) {
    return Error("the invite is not from this relay's owner");
  }
  if (invite.invitee_account_id != invitee) {
    return Error("the invite is for another account");
  }
  const uint64_t lifetime = static_cast<uint64_t>(invite.expires_at) - static_cast<uint64_t>(invite.issued_at);
  if (invite.expires_at <= invite.issued_at || lifetime > static_cast<uint64_t>(kMaxRelayInviteLifetimeMs)) {
    return Error("the invite lasts more than 90 days, or not at all");
  }
  if (invite.issued_at > now_ms + kRelayInviteClockSkewMs || now_ms >= invite.expires_at) {
    return Error("the invite is not valid now");
  }
  if (revoked_at != 0 && invite.issued_at <= revoked_at) {
    return Error("the owner revoked this account's invite");
  }
  return invite;
}

bool RelayInviteDueForRenewal(const RelayInvite& invite, const int64_t now_ms) {
  return invite.expires_at - kRelayInviteRenewBeforeMs <= now_ms;
}

std::string_view RelayOfferWhoName(const RelayOfferWho who) {
  return who == RelayOfferWho::Anyone ? "anyone" : "friends";
}

std::string_view RelayOfferPeriodName(const RelayOfferPeriod period) {
  return period == RelayOfferPeriod::None ? "none" : "month";
}

Object RelayOfferToJson(const RelayOffer& offer) {
  Object json;
  json.set(kRelayOfferVersionKey, int64_t{kRelayOfferVersion});
  json.set("provider", offer.provider);
  json.set("relay_id", offer.relay_id.ToString());
  json.set("who", std::string(RelayOfferWhoName(offer.who)));
  Object limits;
  limits.set("retention_days", int64_t{offer.retention_days});
  SetJsonInteger(limits, "max_records", offer.max_records);
  SetJsonInteger(limits, "max_bytes", offer.max_bytes);
  json.set("limits", limits);
  Object price;
  SetJsonInteger(price, "amount_minor", offer.price_minor);
  price.set("currency", offer.currency);
  price.set("period", std::string(RelayOfferPeriodName(offer.period)));
  json.set("price", price);
  json.set("issued_at", offer.issued_at);
  WriteExtB64(json, offer.ext);
  json.set("signature", offer.signature);
  return json;
}

Roe<RelayOffer> RelayOfferFromJson(const Object& json) {
  if (auto version = CheckVersion(json, kRelayOfferVersionKey, "relay offer"); !version) {
    return version.error();
  }
  RelayOffer offer;
  if (auto parsed = ParseOffer(json, offer); !parsed) {
    return parsed.error();
  }
  if (auto algorithm = ReadSignatureAlgorithm(offer.signature, "relay offer signature"); !algorithm) {
    return algorithm.error();
  }
  return offer;
}

ByteVector RelayOfferSignedBytes(const RelayOffer& offer) {
  return SignedBytesWriter(kRelayOfferDomain, kRelayOfferVersion)
      .Utf8(offer.provider)
      .Raw(offer.relay_id.raw())
      .U8(static_cast<uint8_t>(offer.who))
      .U32(offer.retention_days)
      .U64(offer.max_records)
      .U64(offer.max_bytes)
      .U64(offer.price_minor)
      .Utf8(offer.currency)
      .U8(static_cast<uint8_t>(offer.period))
      .I64(offer.issued_at)
      .Finish(offer.ext);
}

Roe<RelayOffer> SignRelayOffer(RelayOffer offer, const ProviderBytesSigner& sign) {
  if (offer.max_records > kMaxJsonInteger || offer.max_bytes > kMaxJsonInteger || offer.price_minor > kMaxJsonInteger) {
    return Error("an offer's max_records, max_bytes and price_minor are at most 2^63 - 1 (JSON integers)");
  }
  auto signature = SignAsProvider(sign, RelayOfferSignedBytes(offer));
  if (!signature) {
    return signature.error();
  }
  offer.signature = std::move(signature.value());
  return offer;
}

SignedReceipt ReadSignedRelayOffer(const Object& json, const std::string& provider_key_b64, RelayOffer* received) {
  RelayOffer offer;
  TypedRead key;
  const SignedReceipt receipt = ReceiveSigned({
      .what = "relay offer",
      .outside_version = OutsideVersionOfJson(json, kRelayOfferVersionKey),
      .versions = kOfferVersions,
      .parse = [&]() { return ParseOffer(json, offer); },
      .algorithms = [&]() -> Roe<void> {
        if (auto algorithm = ReadSignatureAlgorithm(offer.signature, "relay offer signature"); !algorithm) {
          return algorithm;
        }
        return ReadProviderKey(provider_key_b64, key);
      },
      .verify = [&]() { return VerifyByProvider(key, offer.provider, RelayOfferSignedBytes(offer), offer.signature); },
      .ext = &offer.ext,
  });
  if (receipt.accepted() && received != nullptr) {
    *received = std::move(offer);
  }
  return receipt;
}

std::string RelayOfferServiceRef(const RelayOffer& offer) {
  return "offer:" + offer.relay_id.ToString() + ":" + std::to_string(offer.issued_at);
}

} // namespace pbr
