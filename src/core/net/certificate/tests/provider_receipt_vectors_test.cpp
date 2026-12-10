// The provider receipt's vectors (pp-specs contracts/relay/PROVIDER_RECEIPT.md § Vector cases): the signed bytes of
// fixed inputs, and the contract's 23 fixture rows (rows 10 and 16 split by alternative), each with the service's
// provider card and relay certificates, the request's account, key, card and PeerId, the revokes held, the clock and
// the verdict. Every implementation (a serving node's registrar and services, the relay, the LLM gateway, an egress)
// reads pp-specs' vectors/provider_receipt_vectors.json; PP_WRITE_PROVIDER_RECEIPT_VECTORS=<path> writes a fresh one.
//
// ML-DSA signing is hedged: the signed objects (receipts, revokes, cards, certificates) are frozen as written and must
// read as each case says; the rest of the file (keys from seeds, the signed bytes, the fields, the verdicts) is what the
// builders below make.

#include "core/net/certificate/ProviderReceipt.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "common/ValueJson.h"
#include "core/base/testing/VectorFile.h"
#include "core/crypto/SignedBytes.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;
using pp::common::Array;
using pp::common::Object;
using pp::common::ObjectValue;
using pp::common::Value;
using test::kReceiptDayMs;
using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::ReceiptWorld;
using test::SeededKey;
using test::VectorFile;
using test::WithoutKeys;
using test::World;

const VectorFile kFile{PP_PROVIDER_RECEIPT_VECTORS_PATH, "PP_WRITE_PROVIDER_RECEIPT_VECTORS"};
/** The fields that hold a hedged signature, or a blob that carries one. */
const std::set<std::string> kSigned = {"signature", "card_signature_b64", "kem_binding_b64", "certificate_b64"};

constexpr int64_t kWeekMs = 7 * kReceiptDayMs;

ExtArea OneEntry(const uint16_t type) {
  return ExtArea::FromEntries({{.type = type, .value = {0xca, 0xfe}}}).value();
}

/** `000102…0e` and the case's number last, so no two fixtures share a receipt id. */
ProviderReceiptId IdOf(const int number) {
  ProviderReceiptId id = test::FixedReceiptId();
  id.back() = static_cast<uint8_t>(number);
  return id;
}

/** The fixture receipt: for the admitted account, issued at now for 7 days (fields only; unsigned). */
ProviderReceipt Receipt(const int number, const ProviderReceiptSigner& signer = {},
                        std::vector<std::string> services = {}) {
  return ProviderReceipt{.provider = World().provider.account_id,
                         .signer = signer,
                         .account_id = World().account.account_id,
                         .services = std::move(services),
                         .receipt_id = IdOf(number),
                         .issued_at = kReceiptNowMs,
                         .expires_at = kReceiptNowMs + kWeekMs};
}

const SeededKey& KeyOf(const ProviderReceiptSigner& signer) {
  return signer.IsProvider() ? World().provider : World().relay_signing;
}

Object Signed(const ProviderReceipt& receipt, const SeededKey& key) {
  return ProviderReceiptToJson(SignProviderReceipt(receipt, key.Signer()).value());
}
Object Signed(const ProviderReceipt& receipt) {
  return Signed(receipt, KeyOf(receipt.signer));
}

ProviderReceiptRevoke Revoke(const int64_t revoked_at, const std::string& account_id = World().account.account_id) {
  return ProviderReceiptRevoke{.provider = World().provider.account_id,
                               .signer = World().RelaySigner(),
                               .account_id = account_id,
                               .revoked_at = revoked_at};
}
Object Signed(const ProviderReceiptRevoke& revoke, const SeededKey& key = World().relay_signing) {
  return ProviderReceiptRevokeToJson(SignProviderReceiptRevoke(revoke, key.Signer()).value());
}

/** A request's sender as the file names it. */
Object Requester(const SeededKey& key, const SeededKey& account = World().account, const std::string& card = "",
                 const std::string& amp_peer_id = "") {
  Object requester;
  requester.set("account_id", account.account_id);
  requester.set("signing_key_b64", key.typed_key_b64);
  if (!card.empty()) {
    requester.set("account_card", card);
  }
  if (!amp_peer_id.empty()) {
    requester.set("amp_peer_id", amp_peer_id);
  }
  return requester;
}

struct Case {
  int row = 0;
  std::string name;
  std::string description;
  std::string verdict;
  int64_t now_ms = kReceiptNowMs;
  std::string service = kReceiptServiceRelay;
  /** The service's provider: the card (by name) and the certificates (by name) it holds. */
  std::string provider_card = "provider";
  std::vector<std::string> certificates = {"owned"};
  /** A receipt case: the receipt, the request, the revokes held. */
  std::optional<Object> receipt;
  Object requester = Requester(World().account);
  std::vector<Object> revokes;
  /** A revoke case: the revoke offered. */
  std::optional<Object> revoke;
};

std::vector<Case> Cases() {
  const ReceiptWorld& w = World();
  std::vector<Case> cases;
  const auto add = [&cases](Case c) { cases.push_back(std::move(c)); };

  add({.row = 1,
       .name = "provider_signer_all",
       .description = "signer provider, \"all\", request signed by the "
                      "account key",
       .verdict = "accepted",
       .receipt = Signed(Receipt(1))});
  add({.row = 2,
       .name = "relay_signer_llm_relay",
       .description = "signer the relay (owned both ways), "
                      "[\"llm\", \"relay\"]",
       .verdict = "accepted",
       .receipt = Signed(Receipt(2, w.RelaySigner(), {"llm", "relay"}))});
  ProviderReceipt entry = Receipt(3);
  entry.ext = OneEntry(0x0042);
  add({.row = 3,
       .name = "unknown_non_critical_entry",
       .description = "one unknown non-critical entry: accepted, "
                      "the entry kept (the receipt writes back as received)",
       .verdict = "accepted",
       .receipt = Signed(entry)});
  add({.row = 4,
       .name = "device_key_over_amp",
       .description = "request signed by the device key, the account's "
                      "newest card listing the device, over Amp from its PeerId",
       .verdict = "accepted",
       .receipt = Signed(Receipt(4)),
       .requester = Requester(w.device, w.account, "account", w.device.peer_id)});
  add({.row = 5,
       .name = "now_is_expires_at",
       .description = "read at now = expires_at",
       .verdict = "receipt_expired",
       .now_ms = kReceiptNowMs + kWeekMs,
       .receipt = Signed(Receipt(5))});
  ProviderReceipt ahead = Receipt(6);
  ahead.issued_at = kReceiptNowMs + 6 * kReceiptMinuteMs;
  ahead.expires_at = ahead.issued_at + kWeekMs;
  add({.row = 6,
       .name = "issued_6_minutes_ahead",
       .description = "issued_at = now + 6 min (5 min skew allowed)",
       .verdict = "invalid_receipt",
       .receipt = Signed(ahead)});
  ProviderReceipt long_lived = Receipt(7);
  long_lived.expires_at = kReceiptNowMs + 30 * kReceiptDayMs + 1;
  add({.row = 7,
       .name = "lifetime_30_days_and_1_ms",
       .description = "expires_at - issued_at = 30 days + 1 ms",
       .verdict = "invalid_receipt",
       .receipt = Signed(long_lived)});
  add({.row = 8,
       .name = "wrong_provider",
       .description = "the service's provider is account 0x24",
       .verdict = "invalid_receipt",
       .provider_card = "other",
       .certificates = {},
       .receipt = Signed(Receipt(8))});
  add({.row = 9,
       .name = "wrong_provider_key",
       .description = "signed by key 0x24 as signer provider",
       .verdict = "invalid_receipt",
       .receipt = Signed(Receipt(9), w.other)});
  add({.row = 10,
       .name = "relay_certificate_names_another_owner",
       .description = "signer the relay, whose "
                      "certificate's owner is account 0x24",
       .verdict = "invalid_receipt",
       .certificates = {"other_owner"},
       .receipt = Signed(Receipt(10, w.RelaySigner()))});
  add({.row = 10,
       .name = "relay_not_in_owned_relays",
       .description = "signer the relay, which the provider's card "
                      "does not list in owned_relays",
       .verdict = "invalid_receipt",
       .provider_card = "provider_without_relay",
       .receipt = Signed(Receipt(11, w.RelaySigner()))});
  add({.row = 11,
       .name = "wrong_account",
       .description = "request signed for account 0x24 (by its key)",
       .verdict = "invalid_receipt",
       .receipt = Signed(Receipt(12)),
       .requester = Requester(w.other, w.other)});
  Object flipped = Signed(Receipt(13));
  ByteVector signature = Base64Decode(flipped.getString("signature").value()).value();
  signature.back() ^= 0x01;
  flipped.set("signature", Base64Encode(signature));
  add({.row = 12,
       .name = "signature_byte_flipped",
       .description = "the signature's last byte flipped",
       .verdict = "invalid_receipt",
       .receipt = flipped});
  add({.row = 13,
       .name = "revoked_at_issued_at",
       .description = "a revoke (signer the relay) with revoked_at = "
                      "issued_at",
       .verdict = "receipt_revoked",
       .receipt = Signed(Receipt(14)),
       .revokes = {Signed(Revoke(kReceiptNowMs))}});
  add({.row = 14,
       .name = "revoked_before_issue",
       .description = "a revoke with revoked_at = issued_at - 1: a receipt "
                      "issued after it",
       .verdict = "accepted",
       .receipt = Signed(Receipt(15)),
       .revokes = {Signed(Revoke(kReceiptNowMs - 1))}});
  add({.row = 15,
       .name = "llm_only_at_relay",
       .description = "services [\"llm\"] at a relay service",
       .verdict = "receipt_required",
       .receipt = Signed(Receipt(16, {}, {"llm"}))});
  int number = 17;
  for (const auto& [name, services] : std::vector<std::pair<std::string, std::vector<std::string>>>{
           {"services_unsorted", {"relay", "llm"}},
           {"services_name_twice", {"llm", "llm"}},
           {"services_empty_name", {"", "llm"}},
           {"services_name_with_underscore", {"llm", "vpn_egress"}}}) {
    add({.row = 16,
         .name = name,
         .description = "a services list out of its rules, signed",
         .verdict = "invalid_receipt",
         .receipt = Signed(Receipt(number++, {}, services))});
  }
  Object version_2 = Signed(Receipt(21));
  version_2.set(kProviderReceiptVersionKey, int64_t{2});
  add({.row = 17,
       .name = "receipt_version_2",
       .description = "receipt_version 2: read first, nothing else",
       .verdict = "relay_upgrade_required",
       .receipt = version_2});
  Object no_version = Signed(Receipt(22));
  no_version.erase(kProviderReceiptVersionKey);
  add({.row = 18,
       .name = "receipt_version_missing",
       .description = "no receipt_version",
       .verdict = "client_upgrade_required",
       .receipt = no_version});
  ProviderReceipt critical = Receipt(23);
  critical.ext = OneEntry(0x8042);
  add({.row = 19,
       .name = "unknown_critical_entry",
       .description = "an unknown critical entry, the signature valid",
       .verdict = "relay_upgrade_required",
       .receipt = Signed(critical)});
  Object unknown_alg = Signed(Receipt(24));
  ByteVector typed = Base64Decode(unknown_alg.getString("signature").value()).value();
  typed[0] = 0x7f;
  unknown_alg.set("signature", Base64Encode(typed));
  add({.row = 20,
       .name = "unknown_signature_algorithm",
       .description = "signature algorithm id 0x7f",
       .verdict = "relay_upgrade_required",
       .receipt = unknown_alg});
  add({.row = 21,
       .name = "device_not_on_newest_card",
       .description = "request signed by the device key; the "
                      "account's newest card lists only its account key",
       .verdict = "account_card_mismatch",
       .receipt = Signed(Receipt(25)),
       .requester = Requester(w.device, w.account, "account_newer_without_device")});
  ProviderReceiptRevoke by_other = Revoke(kReceiptNowMs);
  by_other.signer = {};
  add({.row = 22,
       .name = "revoke_signed_by_other_key",
       .description = "a revoke as signer provider, signed by key "
                      "0x24",
       .verdict = "invalid_revoke",
       .revoke = Signed(by_other, w.other)});
  add({.row = 23,
       .name = "revoke_of_providers_own_account",
       .description = "a revoke naming the provider's own "
                      "account (signer the relay)",
       .verdict = "invalid_revoke",
       .revoke = Signed(Revoke(kReceiptNowMs, w.provider.account_id))});
  return cases;
}

/** The cards and certificates the cases name. */
Object Cards() {
  const ReceiptWorld& w = World();
  Object cards;
  cards.set("provider", AccountCardToJson(w.ProviderCard(true)));
  cards.set("provider_without_relay", AccountCardToJson(w.ProviderCard(false)));
  cards.set("other", AccountCardToJson(w.other.Card({w.other.Device()})));
  cards.set("account", AccountCardToJson(w.AccountCardListingDevice(true)));
  cards.set("account_newer_without_device", AccountCardToJson(w.AccountCardListingDevice(false)));
  return cards;
}

Object Certificates() {
  Object certificates;
  for (const auto& [name, owner] : std::vector<std::pair<std::string, std::string>>{
           {"owned", World().provider.account_id}, {"other_owner", World().other.account_id}}) {
    Object row;
    row.set("owner", owner);
    row.set("certificate_b64", Base64Encode(World().CertificateBlob(1, owner)));
    certificates.set(name, row);
  }
  return certificates;
}

Object SignBytesCase(const std::string& name, const Object& fields, const ByteVector& bytes) {
  Object row;
  row.set("name", name);
  Object unsigned_fields = fields;
  unsigned_fields.erase("signature");
  row.set(fields.contains(kProviderReceiptVersionKey) ? "receipt" : "revoke", unsigned_fields);
  row.set("signed_bytes_hex", BytesToHex(bytes));
  return row;
}

Object BuildVectors() {
  const ReceiptWorld& w = World();
  Object root;
  root.set("description",
           "Provider receipt (pp-specs contracts/relay/PROVIDER_RECEIPT.md): the signed bytes of fixed inputs, and "
           "each fixture with what the service holds, the request, and the verdict. ML-DSA-65 keys from 32 bytes of "
           "the seed byte, ML-KEM keys from 64; signatures are hedged, so signed objects are as written.");
  root.set("format", int64_t{1});
  root.set("domain", std::string(kProviderReceiptDomain));
  root.set("revoke_domain", std::string(kProviderReceiptRevokeDomain));
  root.set("now_ms", kReceiptNowMs);
  Object keys;
  for (const SeededKey* key :
       {&w.provider, &w.account, &w.device, &w.other, &w.relay_operator, &w.relay_transport, &w.relay_signing}) {
    Object k;
    k.set("seed_hex", BytesToHex(ByteVector(pp::crypto::kMlDsa65SeedBytes, key->seed)));
    k.set("typed_public_key_b64", key->typed_key_b64);
    k.set("account_id", key->account_id);
    k.set("peer_id", key->peer_id);
    keys.set(key->name, k);
  }
  root.set("keys", keys);
  root.set("relay_id", w.relay_id.ToString());
  root.set("cards", Cards());
  root.set("certificates", Certificates());

  ProviderReceipt fixed = Receipt(0);
  fixed.receipt_id = test::FixedReceiptId();
  ProviderReceipt by_relay = fixed;
  by_relay.signer = w.RelaySigner();
  by_relay.services = {"llm", "relay"};
  ProviderReceipt with_entry = fixed;
  with_entry.ext = OneEntry(0x0042);
  const ProviderReceiptRevoke revoke = Revoke(kReceiptNowMs);
  std::vector<Value> sign_bytes;
  for (const auto& [name, receipt] :
       std::vector<std::pair<std::string, ProviderReceipt>>{{"provider_all_empty_area", fixed},
                                                            {"relay_llm_relay", by_relay},
                                                            {"unknown_non_critical_entry", with_entry}}) {
    sign_bytes.push_back(
        ObjectValue(SignBytesCase(name, ProviderReceiptToJson(receipt), ProviderReceiptSignedBytes(receipt))));
  }
  sign_bytes.push_back(ObjectValue(
      SignBytesCase("revoke", ProviderReceiptRevokeToJson(revoke), ProviderReceiptRevokeSignedBytes(revoke))));
  root.set("sign_bytes", pp::common::makeArray(std::move(sign_bytes)));

  std::vector<Value> rows;
  for (const Case& c : Cases()) {
    Object row;
    row.set("name", c.name);
    row.set("contract_row", int64_t{c.row});
    row.set("description", c.description);
    row.set("now_ms", c.now_ms);
    row.set("service", c.service);
    Object service_provider;
    service_provider.set("card", c.provider_card);
    std::vector<Value> certificates;
    for (const std::string& name : c.certificates) {
      certificates.emplace_back(name);
    }
    service_provider.set("certificates", pp::common::makeArray(std::move(certificates)));
    row.set("service_provider", service_provider);
    if (c.receipt) {
      row.set("receipt", *c.receipt);
      row.set("requester", c.requester);
      std::vector<Value> revokes;
      for (const Object& r : c.revokes) {
        revokes.push_back(ObjectValue(r));
      }
      row.set("revokes", pp::common::makeArray(std::move(revokes)));
    } else {
      row.set("revoke", *c.revoke);
    }
    row.set("verdict", c.verdict);
    rows.push_back(ObjectValue(std::move(row)));
  }
  root.set("cases", pp::common::makeArray(std::move(rows)));
  return root;
}

/** A card of the file, as a service reads it (the receiver's order). */
std::optional<AccountCard> CardOf(const Object& file, const std::string& name, const int64_t now_ms) {
  const Object* json = file.getObject("cards") != nullptr ? file.getObject("cards")->getObject(name) : nullptr;
  AccountCard card;
  if (json == nullptr || !ReceiveAccountCard(*json, now_ms, &card).accepted()) {
    return std::nullopt;
  }
  return card;
}

/** What a service of the case's provider answers, reading the file's objects. */
std::string Evaluate(const Object& file, const Object& row) {
  const int64_t now_ms = row.getIf<int64_t>("now_ms").value_or(0);
  const Object* holder = row.getObject("service_provider");
  if (holder == nullptr) {
    return "no service_provider";
  }
  std::vector<RelayCertificate> certificates;
  for (const Value& name : holder->getArray("certificates")->elements) {
    const Object* entry = file.getObject("certificates")->getObject(pp::common::asString(name).value_or(""));
    const auto check =
        ReceiveRelayCertificateB64(entry != nullptr ? entry->getString("certificate_b64").value_or("") : "", RelayId{},
                                   now_ms, kRelayCertificateVersion2);
    if (!check.accepted()) {
      return "a certificate does not read: " + check.detail;
    }
    certificates.push_back(*check.certificate);
  }
  const auto card = CardOf(file, holder->getString("card").value_or(""), now_ms);
  if (!card) {
    return "the provider's card does not read";
  }
  const auto authority = ProviderAuthorityFromCard(*card, std::move(certificates), now_ms);
  if (!authority) {
    return "no authority: " + authority.error().message;
  }
  if (const Object* revoke = row.getObject("revoke")) {
    return std::string(ProviderReceiptVerdictName(ReceiveProviderReceiptRevoke(*revoke, *authority, now_ms).verdict));
  }
  std::vector<ProviderReceiptRevoke> revokes;
  for (const Value& item : row.getArray("revokes")->elements) {
    ProviderReceiptRevoke revoke;
    const auto check = ReceiveProviderReceiptRevoke(*pp::common::asObject(item), *authority, now_ms, &revoke);
    if (!check.accepted()) {
      return "a revoke held does not verify: " + check.detail;
    }
    revokes.push_back(std::move(revoke));
  }
  const Object& request = *row.getObject("requester");
  ReceiptRequester requester{.account_id = request.getString("account_id").value_or(""),
                             .signing_key_b64 = request.getString("signing_key_b64").value_or(""),
                             .amp_peer_id = request.getString("amp_peer_id").value_or("")};
  if (const auto name = request.getString("account_card")) {
    requester.account_card = CardOf(file, *name, now_ms);
    if (!requester.account_card) {
      return "the account's card does not read";
    }
  }
  const Object& json = *row.getObject("receipt");
  ProviderReceipt received;
  const ProviderReceiptCheck check = VerifyProviderReceipt(json, row.getString("service").value_or(""), *authority,
                                                           requester, revokes, now_ms, &received);
  if (check.accepted() && pp::common::DumpJson(ProviderReceiptToJson(received)) != pp::common::DumpJson(json)) {
    return "accepted, but not kept as received";
  }
  return std::string(ProviderReceiptVerdictName(check.verdict));
}

void ExpectEveryCaseReadsAsItSays(const Object& file) {
  const Array* rows = file.getArray("cases");
  ASSERT_NE(rows, nullptr);
  std::set<int64_t> contract_rows;
  for (const Value& item : rows->elements) {
    const Object& row = *pp::common::asObject(item);
    EXPECT_EQ(Evaluate(file, row), row.getString("verdict").value_or("")) << row.getString("name").value_or("");
    contract_rows.insert(row.getIf<int64_t>("contract_row").value_or(0));
  }
  EXPECT_EQ(contract_rows.size(), 23u) << "every row of the contract's table";
}

void ExpectTheSignedBytesAreTheFields(const Object& file) {
  const Array* cases = file.getArray("sign_bytes");
  ASSERT_NE(cases, nullptr);
  ASSERT_EQ(cases->elements.size(), 4u);
  const std::string any_signature = Base64Encode(TypedSignature(ByteVector(3309, 1)).value());
  for (const Value& item : cases->elements) {
    const Object& row = *pp::common::asObject(item);
    const std::string name = row.getString("name").value_or("");
    ByteVector bytes;
    if (const Object* receipt = row.getObject("receipt")) {
      Object fields = *receipt;
      fields.set("signature", any_signature);
      bytes = ProviderReceiptSignedBytes(ProviderReceiptFromJson(fields).value());
    } else {
      Object fields = *row.getObject("revoke");
      fields.set("signature", any_signature);
      bytes = ProviderReceiptRevokeSignedBytes(ProviderReceiptRevokeFromJson(fields).value());
    }
    EXPECT_EQ(BytesToHex(bytes), row.getString("signed_bytes_hex").value_or("")) << name;
    EXPECT_EQ(SignedBytesVersion(bytes), kProviderReceiptVersion) << name;
  }
}

} // namespace

TEST(ProviderReceiptVectorsTest, EveryFreshCaseReadsAsItSays) {
  const Object fresh = BuildVectors();
  ExpectEveryCaseReadsAsItSays(fresh);
  ExpectTheSignedBytesAreTheFields(fresh);
}

TEST(ProviderReceiptVectorsTest, WriteAFreshFileWhenAsked) {
  if (!kFile.WriteRequested()) {
    GTEST_SKIP() << kFile.SkipReason();
  }
  ASSERT_TRUE(kFile.Write(BuildVectors()));
}

// Until pp-specs at the pinned tag has the file (it arrives with this format), the committed-file checks skip.
TEST(ProviderReceiptVectorsTest, TheCommittedFileIsWhatTheBuildersMakeAndReadsAsItSays) {
  if (!std::filesystem::exists(kFile.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kFile.committed_path();
  }
  const Object file = kFile.Read();
  EXPECT_EQ(VectorFile::Text(WithoutKeys(file, kSigned)), VectorFile::Text(WithoutKeys(BuildVectors(), kSigned)))
      << kFile.RegenerateHint();
  ExpectEveryCaseReadsAsItSays(file);
  ExpectTheSignedBytesAreTheFields(file);
}

} // namespace pp::core
