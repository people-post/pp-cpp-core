#include "core/net/certificate/NodeRelayRecords.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/SignedBytes.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>

namespace pp::core {

namespace {

using pp::crypto::BlobKind;

constexpr SignedVersions kInviteVersions{.floor = kRelayInviteVersion, .current = kRelayInviteVersion};
constexpr SignedVersions kOfferVersions{.floor = kRelayOfferVersion, .current = kRelayOfferVersion};
constexpr SignedVersions kEndVersions{.floor = kRelayEndVersion, .current = kRelayEndVersion};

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

void PutBigEndian(std::vector<uint8_t>& out, const uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<uint8_t>(value >> shift));
  }
}

RelayOfferSet RefusedOffer(std::string reason) {
  return RelayOfferSet{.verdict = RelayOfferSetVerdict::kRefused, .reason = std::move(reason)};
}

RelayOfferSet OwnerOnlyOffer(std::string reason) {
  return RelayOfferSet{.verdict = RelayOfferSetVerdict::kRefused, .owner_only = true, .reason = std::move(reason)};
}

/**
 * The owner's calls' first check (pp-specs OWNER_STATUS.md § Refusals): a relay that names no owner, or a record whose
 * `provider` is another account, is `owner_only`. A relay that holds no key of its owner yet goes on to the signature
 * check, which refuses (`invalid_request`), as does a record whose signature fails.
 */
std::optional<std::string> NotTheOwners(const Object& json, const std::string& owner,
                                        const std::string& owner_key_b64) {
  if (owner.empty()) {
    return "the relay names no owner";
  }
  if (owner_key_b64.empty()) {
    return std::nullopt;
  }
  if (const auto provider = json.getString("provider"); provider && *provider != owner) {
    return "the record is not from this relay's owner";
  }
  return std::nullopt;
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

Roe<void> ParseEndNotice(const Object& json, RelayEndNotice& notice) {
  const auto relay = RelayId::Parse(json.getString("relay_id").value_or(""));
  notice.provider = json.getString("provider").value_or("");
  const auto issued = json.getIf<int64_t>("issued_at");
  const auto ends = json.getIf<int64_t>("ends_at");
  notice.signature = json.getString("signature").value_or("");
  if (!relay || relay->empty() || !IsProviderRecordId(notice.provider) || !issued || !ends || *ends < 0 ||
      notice.signature.empty()) {
    return Error("the end notice's fields are malformed");
  }
  auto ext = ReadExtB64(json);
  if (!ext) {
    return Error("the end notice's ext_b64: " + ext.error().message);
  }
  notice.relay_id = *relay;
  notice.issued_at = *issued;
  notice.ends_at = *ends;
  notice.ext = std::move(ext.value());
  return {};
}

RelayEndSet RefusedEnd(std::string reason) {
  return RelayEndSet{.verdict = RelayEndSetVerdict::kRefused, .reason = std::move(reason)};
}

RelayEndSet OwnerOnlyEnd(std::string reason) {
  return RelayEndSet{.verdict = RelayEndSetVerdict::kRefused, .owner_only = true, .reason = std::move(reason)};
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
  if (RelayOfferIsPriced(offer)) {
    if (auto payment = RelayOfferPayment(offer); !payment) {
      return payment.error();
    }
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

std::optional<RelayPayTo> RelayOfferPayTo(const RelayOffer& offer) {
  const pp::ExtArea::Entry* entry = offer.ext.Find(kRelayPayToEntryType);
  if (entry == nullptr) {
    return std::nullopt;
  }
  SignedBlobReader in(entry->value);
  RelayPayTo pay_to;
  pay_to.network_id = in.Utf8();
  pay_to.account = in.U64();
  if (!in.Done() || !IsProviderRecordId(pay_to.network_id)) {
    return std::nullopt;
  }
  return pay_to;
}

Roe<pp::ExtArea> WithRelayPayTo(const pp::ExtArea& ext, const RelayPayTo& pay_to) {
  if (!IsProviderRecordId(pay_to.network_id)) {
    return Error("pay_to: a network id of 1 to 256 bytes of text");
  }
  std::vector<uint8_t> value;
  PutBigEndian(value, pay_to.network_id.size());
  value.insert(value.end(), pay_to.network_id.begin(), pay_to.network_id.end());
  PutBigEndian(value, pay_to.account);
  std::vector<pp::ExtArea::Entry> entries;
  for (const pp::ExtArea::Entry& entry : ext.entries()) {
    if (entry.type != kRelayPayToEntryType) {
      entries.push_back(entry);
    }
  }
  entries.push_back({.type = kRelayPayToEntryType, .value = std::move(value)});
  auto area = pp::ExtArea::FromEntries(std::move(entries));
  if (!area) {
    return Error("pay_to: the offer's extension area is full");
  }
  return std::move(area.value());
}

Roe<RelayPayTo> RelayOfferPayment(const RelayOffer& offer) {
  if (!RelayOfferIsPriced(offer)) {
    return Error("the offer is free: nothing to pay");
  }
  if (offer.currency != kRelayOfferCurrency) {
    return Error("a priced offer is paid in " + std::string(kRelayOfferCurrency) + " only");
  }
  if (offer.period != RelayOfferPeriod::Month) {
    return Error("a priced offer has period month");
  }
  if (offer.price_minor > kMaxRelayOfferPriceMinor) {
    return Error("a priced offer's price_minor is at most (2^64 - 1) / 12");
  }
  std::optional<RelayPayTo> pay_to = RelayOfferPayTo(offer);
  if (!pay_to) {
    return Error("a priced offer names where it is paid (a well-formed pay_to entry)");
  }
  return std::move(*pay_to);
}

bool RelayOfferWithin(const RelayOffer& offer, const RelayMailboxLimits& enforced) {
  return offer.retention_days <= enforced.retention_days && offer.max_records <= enforced.max_records &&
         offer.max_bytes <= enforced.max_bytes;
}

std::string_view RelayPaymentUnavailableReasonName(const RelayPaymentUnavailableReason reason) {
  switch (reason) {
    case RelayPaymentUnavailableReason::kNoNetwork:
      return "no_network";
    case RelayPaymentUnavailableReason::kLedgerUnreachable:
      return "ledger_unreachable";
    case RelayPaymentUnavailableReason::kWrongNetwork:
      return "wrong_network";
    case RelayPaymentUnavailableReason::kHistoryInDoubt:
      return "history_in_doubt";
    case RelayPaymentUnavailableReason::kNoAccount:
      return "no_account";
    case RelayPaymentUnavailableReason::kNone:
    case RelayPaymentUnavailableReason::kOther:
      break;
  }
  return "";
}

RelayPaymentUnavailableReason RelayPaymentUnavailableReasonOf(const std::string_view name) {
  if (name.empty()) {
    return RelayPaymentUnavailableReason::kNone;
  }
  for (const RelayPaymentUnavailableReason reason :
       {RelayPaymentUnavailableReason::kNoNetwork, RelayPaymentUnavailableReason::kLedgerUnreachable,
        RelayPaymentUnavailableReason::kWrongNetwork, RelayPaymentUnavailableReason::kHistoryInDoubt,
        RelayPaymentUnavailableReason::kNoAccount}) {
    if (RelayPaymentUnavailableReasonName(reason) == name) {
      return reason;
    }
  }
  return RelayPaymentUnavailableReason::kOther;
}

RelayOfferSet ReceiveRelayOfferSet(const Object& json, const RelayId& relay_id, const std::string& owner,
                                   const std::string& owner_key_b64, const std::vector<RelayOffer>& held,
                                   const std::vector<std::string>& known_networks, const int64_t now_ms,
                                   const std::optional<RelayMailboxLimits>& enforced) {
  if (auto not_the_owners = NotTheOwners(json, owner, owner_key_b64)) {
    return OwnerOnlyOffer(std::move(*not_the_owners));
  }
  RelayOffer offer;
  if (const SignedReceipt read = ReadSignedRelayOffer(json, owner_key_b64, &offer); !read.accepted()) {
    if (read.needs_update()) {
      return RelayOfferSet{.verdict = RelayOfferSetVerdict::kUpgradeRequired, .reason = read.ToError().message};
    }
    return RefusedOffer(read.ToError().message);
  }
  if (offer.relay_id != relay_id) {
    return RefusedOffer("the offer is for another relay");
  }
  if (offer.provider != owner) {
    return OwnerOnlyOffer("the offer is not from this relay's owner");
  }
  if (offer.who != RelayOfferWho::Friends) {
    return RefusedOffer("offers are to friends only for now");
  }
  if (offer.issued_at > now_ms + kRelayInviteClockSkewMs) {
    return RefusedOffer("the offer is issued more than 5 minutes ahead");
  }
  std::optional<RelayPayTo> pay_to;
  if (RelayOfferIsPriced(offer)) {
    auto payment = RelayOfferPayment(offer);
    if (!payment) {
      return RefusedOffer(payment.error().message);
    }
    pay_to = std::move(payment.value());
  }
  const auto same_who = std::find_if(held.begin(), held.end(), [&](const RelayOffer& h) { return h.who == offer.who; });
  if (same_who != held.end()) {
    if (*same_who == offer) {
      return RelayOfferSet{.verdict = RelayOfferSetVerdict::kAlreadyHeld, .offer = std::move(offer)};
    }
    if (offer.issued_at <= same_who->issued_at) {
      return RefusedOffer("the offer is not newer than the one held");
    }
  }
  if (enforced && !RelayOfferWithin(offer, *enforced)) {
    return RelayOfferSet{.verdict = RelayOfferSetVerdict::kRefused,
                         .above_limits = true,
                         .reason = "the offer promises more than the relay enforces"};
  }
  if (pay_to && std::find(known_networks.begin(), known_networks.end(), pay_to->network_id) == known_networks.end()) {
    return RelayOfferSet{.verdict = RelayOfferSetVerdict::kPaymentUnavailable,
                         .offer = std::move(offer),
                         .payment_reason = RelayPaymentUnavailableReason::kNoNetwork,
                         .reason = "no ledger network card or setting for the offer's network"};
  }
  return RelayOfferSet{.verdict = RelayOfferSetVerdict::kTaken, .offer = std::move(offer)};
}

std::string RelayOfferServiceRef(const RelayOffer& offer) {
  return "offer:" + offer.relay_id.ToString() + ":" + std::to_string(offer.issued_at);
}

Object RelayEndNoticeToJson(const RelayEndNotice& notice) {
  Object json;
  json.set(kRelayEndVersionKey, int64_t{kRelayEndVersion});
  json.set("provider", notice.provider);
  json.set("relay_id", notice.relay_id.ToString());
  json.set("issued_at", notice.issued_at);
  json.set("ends_at", notice.ends_at);
  WriteExtB64(json, notice.ext);
  json.set("signature", notice.signature);
  return json;
}

Roe<RelayEndNotice> RelayEndNoticeFromJson(const Object& json) {
  if (auto version = CheckVersion(json, kRelayEndVersionKey, "relay end notice"); !version) {
    return version.error();
  }
  RelayEndNotice notice;
  if (auto parsed = ParseEndNotice(json, notice); !parsed) {
    return parsed.error();
  }
  if (auto algorithm = ReadSignatureAlgorithm(notice.signature, "relay end notice signature"); !algorithm) {
    return algorithm.error();
  }
  return notice;
}

ByteVector RelayEndNoticeSignedBytes(const RelayEndNotice& notice) {
  return SignedBytesWriter(kRelayEndDomain, kRelayEndVersion)
      .Utf8(notice.provider)
      .Raw(notice.relay_id.raw())
      .I64(notice.issued_at)
      .I64(notice.ends_at)
      .Finish(notice.ext);
}

Roe<RelayEndNotice> SignRelayEndNotice(RelayEndNotice notice, const ProviderBytesSigner& sign) {
  if (notice.ends_at < 0) {
    return Error("an end notice's ends_at is a time, or 0 to withdraw one");
  }
  auto signature = SignAsProvider(sign, RelayEndNoticeSignedBytes(notice));
  if (!signature) {
    return signature.error();
  }
  notice.signature = std::move(signature.value());
  return notice;
}

SignedReceipt ReadSignedRelayEndNotice(const Object& json, const std::string& provider_key_b64,
                                       RelayEndNotice* received) {
  RelayEndNotice notice;
  TypedRead key;
  const SignedReceipt receipt = ReceiveSigned({
      .what = "relay end notice",
      .outside_version = OutsideVersionOfJson(json, kRelayEndVersionKey),
      .versions = kEndVersions,
      .parse = [&]() { return ParseEndNotice(json, notice); },
      .algorithms = [&]() -> Roe<void> {
        if (auto algorithm = ReadSignatureAlgorithm(notice.signature, "relay end notice signature"); !algorithm) {
          return algorithm;
        }
        return ReadProviderKey(provider_key_b64, key);
      },
      .verify =
          [&]() { return VerifyByProvider(key, notice.provider, RelayEndNoticeSignedBytes(notice), notice.signature); },
      .ext = &notice.ext,
  });
  if (receipt.accepted() && received != nullptr) {
    *received = std::move(notice);
  }
  return receipt;
}

RelayEndSet ReceiveRelayEndSet(const Object& json, const RelayId& relay_id, const std::string& owner,
                               const std::string& owner_key_b64, const std::optional<RelayEndNotice>& held,
                               const uint64_t grace_s, const int64_t now_ms) {
  if (auto not_the_owners = NotTheOwners(json, owner, owner_key_b64)) {
    return OwnerOnlyEnd(std::move(*not_the_owners));
  }
  RelayEndNotice notice;
  if (const SignedReceipt read = ReadSignedRelayEndNotice(json, owner_key_b64, &notice); !read.accepted()) {
    if (read.needs_update()) {
      return RelayEndSet{.verdict = RelayEndSetVerdict::kUpgradeRequired, .reason = read.ToError().message};
    }
    return RefusedEnd(read.ToError().message);
  }
  if (notice.relay_id != relay_id) {
    return RefusedEnd("the end notice is for another relay");
  }
  if (notice.provider != owner) {
    return OwnerOnlyEnd("the end notice is not from this relay's owner");
  }
  if (notice.issued_at > now_ms + kRelayInviteClockSkewMs) {
    return RefusedEnd("the end notice is issued more than 5 minutes ahead");
  }
  if (held) {
    if (*held == notice) {
      return RelayEndSet{.verdict = RelayEndSetVerdict::kAlreadyHeld, .notice = std::move(notice)};
    }
    if (notice.issued_at <= held->issued_at) {
      return RefusedEnd("the end notice is not newer than the one held");
    }
  }
  constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
  const int64_t grace_ms = grace_s > static_cast<uint64_t>(kMax / 1000) ? kMax : static_cast<int64_t>(grace_s) * 1000;
  const int64_t earliest = notice.issued_at > kMax - grace_ms ? kMax : notice.issued_at + grace_ms;
  if (notice.ends_at != 0 && notice.ends_at < earliest) {
    return RefusedEnd("the end notice ends less than a grace period after it is issued");
  }
  return RelayEndSet{.verdict = RelayEndSetVerdict::kTaken, .notice = std::move(notice)};
}

RelayMembership RelayMembershipOf(const Object& answer) {
  return answer.getString(kRelayMembershipKey).value_or("") == "revoked" ? RelayMembership::kRevoked
                                                                         : RelayMembership::kUnstated;
}

void SetRelayMembership(Object& answer, const RelayMembership membership) {
  if (membership == RelayMembership::kRevoked) {
    answer.set(kRelayMembershipKey, "revoked");
  } else {
    answer.erase(kRelayMembershipKey);
  }
}

} // namespace pp::core
