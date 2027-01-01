#include "core/net/ProviderReceipts.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/net/RelayPayment.h"
#include "core/net/internal/RetryAfter.h"
#include "core/base/BoundedRead.h"
#include "core/types/PlatformLimits.h"

#include "common/AtomicFileWrite.h"
#include "common/Logger.h"
#include "common/Utilities.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <utility>

namespace pp::core {

namespace {

constexpr int64_t kFileVersion = 1;
constexpr char kReceiptRevokedCode[] = "receipt_revoked";
constexpr char kRegistrarUnavailableCode[] = "registrar_unavailable";

std::filesystem::path FilePath(const std::string& profile_data_dir) {
  return std::filesystem::path(profile_data_dir) / "provider_receipts.json";
}

/** In force for `account_id` at `now_ms`: names it, has not ended, and keeps the contract's bounds. */
bool InForce(const ProviderReceipt& receipt, const std::string& account_id, const int64_t now_ms) {
  const int64_t lifetime = receipt.expires_at - receipt.issued_at;
  return !account_id.empty() && receipt.account_id == account_id && !receipt.provider.empty() &&
         now_ms < receipt.expires_at && receipt.issued_at <= now_ms + kProviderReceiptClockSkewMs && lifetime > 0 &&
         lifetime <= kProviderReceiptMaxLifetimeMs;
}

} // namespace

ProviderReceipts::ProviderReceipts(std::string profile_data_dir, Ports ports)
    : profile_data_dir_(std::move(profile_data_dir)), ports_(std::move(ports)) {}

int64_t ProviderReceipts::Now() const {
  if (ports_.now_ms) {
    return ports_.now_ms();
  }
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

void ProviderReceipts::Load() {
  std::lock_guard lock(mu_);
  held_.clear();
  newer_file_ = false;
  if (profile_data_dir_.empty()) {
    return;
  }
  std::ifstream in(FilePath(profile_data_dir_));
  if (!in) {
    return;
  }
  const auto text = ReadBounded(in, kMaxProfileJsonFileBytes);
  if (auto kept = text ? ProviderReceiptsFromJson(*text) : std::nullopt) {
    held_ = std::move(*kept);
    // A pause read back is at most a day from now, whatever the file says (or a clock set back since it was written).
    const int64_t latest = Now() + kMaxRetryAfterS * 1000;
    for (HeldReceipt& held : held_) {
      held.retry_at_ms = std::min(held.retry_at_ms, latest);
    }
    return;
  }
  const auto root = text ? TryParseObject(*text) : std::nullopt;
  newer_file_ = root && root->getIf<int64_t>("schema_version").value_or(0) > kFileVersion;
  logging::getLogger("ProviderReceipts").error
      << "provider_receipts.json refused (" << (newer_file_ ? "a newer schema_version: kept as it is" : "not readable")
      << "); none held";
}

Roe<void> ProviderReceipts::Keep(const Object& json, const std::string& registrar) {
  auto receipt = ProviderReceiptFromJson(json);
  if (!receipt) {
    return Error("provider receipt: " + receipt.error().message);
  }
  return KeepReceipt(std::move(*receipt), registrar);
}

Roe<void> ProviderReceipts::Keep(const Object& json, const std::string& registrar, const std::string& provider) {
  auto receipt = ProviderReceiptFromJson(json);
  if (!receipt) {
    return Error("provider receipt: " + receipt.error().message);
  }
  if (provider.empty() || receipt->provider != provider) {
    return Error("provider receipt: it names another provider than its registrar's");
  }
  return KeepReceipt(std::move(*receipt), registrar);
}

Roe<void> ProviderReceipts::Keep(const Object& json, const std::string& registrar, const ProviderAuthority& authority) {
  ProviderReceipt receipt;
  if (const ProviderReceiptCheck check = ReceiveProviderReceipt(json, authority, Now(), &receipt); !check.accepted()) {
    return Error("provider receipt: it does not verify as its provider's: " + check.detail);
  }
  if (authority.provider.empty() || receipt.provider != authority.provider) {
    return Error("provider receipt: it names another provider than its registrar's");
  }
  return KeepReceipt(std::move(receipt), registrar);
}

Roe<void> ProviderReceipts::KeepReceipt(ProviderReceipt receipt, const std::string& registrar) {
  const std::string account = ports_.account_id ? ports_.account_id() : std::string();
  if (!InForce(receipt, account, Now())) {
    return Error("provider receipt: not this account's, or not in force");
  }
  std::lock_guard lock(mu_);
  const auto it = std::find_if(held_.begin(), held_.end(),
                               [&receipt](const HeldReceipt& h) { return h.receipt.provider == receipt.provider; });
  if (it != held_.end()) {
    if (it->receipt.issued_at > receipt.issued_at) {
      return {}; // a later one is held
    }
    // A receipt whose end did not move (the registration's paid time caps it) is asked again after a pause, not at
    // every sweep: a payment meanwhile moves it, and asking at once gets the same end.
    const int64_t retry_at_ms = receipt.expires_at > it->receipt.expires_at ? 0 : Now() + kUnmovedRetryMs;
    *it = HeldReceipt{.receipt = std::move(receipt), .registrar = registrar, .retry_at_ms = retry_at_ms};
  } else {
    if (held_.size() >= kMaxProviders) {
      return Error("provider receipt: too many providers");
    }
    held_.push_back(HeldReceipt{.receipt = std::move(receipt), .registrar = registrar});
  }
  return SaveLocked();
}

std::optional<ProviderReceipt> ProviderReceipts::For(const std::string& provider,
                                                     const std::string_view service) const {
  const std::string account = ports_.account_id ? ports_.account_id() : std::string();
  const int64_t now = Now();
  std::lock_guard lock(mu_);
  for (const HeldReceipt& held : held_) {
    if (held.receipt.provider == provider && held.receipt.Covers(service) && InForce(held.receipt, account, now)) {
      return held.receipt;
    }
  }
  return std::nullopt;
}

std::vector<HeldReceipt> ProviderReceipts::Held() const {
  std::lock_guard lock(mu_);
  return held_;
}

bool ProviderReceipts::Drop(const std::string& provider) {
  std::lock_guard lock(mu_);
  const size_t before = held_.size();
  std::erase_if(held_, [&provider](const HeldReceipt& h) { return h.receipt.provider == provider; });
  if (held_.size() == before) {
    return false;
  }
  (void)SaveLocked();
  return true;
}

void ProviderReceipts::Sweep() {
  const std::string account = ports_.account_id ? ports_.account_id() : std::string();
  const int64_t now = Now();
  std::vector<std::string> due;
  {
    std::lock_guard lock(mu_);
    const size_t before = held_.size();
    std::erase_if(held_, [&](const HeldReceipt& h) { return !InForce(h.receipt, account, now); });
    if (held_.size() != before) {
      (void)SaveLocked();
    }
    for (const HeldReceipt& held : held_) {
      if (ProviderReceiptDueForRenewal(held.receipt, now) && held.retry_at_ms <= now) {
        due.push_back(held.receipt.provider);
      }
    }
  }
  for (const std::string& provider : due) {
    if (auto renewed = Renew(provider); !renewed) {
      logging::getLogger("ProviderReceipts").warning << "renewal at " << provider << ": " << renewed.error().message;
    }
  }
}

Roe<void> ProviderReceipts::Renew(const std::string& provider) {
  std::string registrar_name;
  {
    std::lock_guard lock(mu_);
    const auto it = std::find_if(held_.begin(), held_.end(),
                                 [&provider](const HeldReceipt& h) { return h.receipt.provider == provider; });
    if (it == held_.end()) {
      return Error("provider receipt: none held for this provider");
    }
    registrar_name = it->registrar;
  }
  const std::string account = ports_.account_id ? ports_.account_id() : std::string();
  const auto registrar = ports_.registrar ? ports_.registrar(registrar_name) : std::nullopt;
  if (account.empty() || !registrar || registrar->transport == nullptr || registrar->audience == nullptr) {
    return Error("provider receipt: its registrar is not reachable now");
  }
  const int64_t timestamp = Now();
  auto signed_call = SignRelayCommand(registrar->audience.get(), ports_.sign, timestamp,
                                      [&](const std::string& audience, const pp::ExtArea& ext) {
                                        return BuildRelayReceiptRenewSignBytes(audience, account, timestamp, ext);
                                      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", account);
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = registrar->transport->Call(relay_op::kReceipt, body);
  if (!answer) {
    return answer.error();
  }
  if (answer->status >= 200 && answer->status < 300) {
    const auto root = TryParseObject(answer->body);
    const Object* receipt = root ? root->getObject("receipt") : nullptr;
    if (receipt == nullptr) {
      return Error("provider receipt: the registrar answered none");
    }
    return Keep(*receipt, registrar_name, provider);
  }
  const std::string code = RelayRefusalCode(answer->body);
  if (code == kReceiptRevokedCode) {
    OnRefused(provider, code);
    return Error("provider receipt: revoked by its provider");
  }
  if (code == kNotRegisteredCode) {
    Drop(provider); // the registration it extended has ended: a new registration brings a new receipt
    return Error("provider receipt: not registered at its registrar");
  }
  if (code == kRegistrarUnavailableCode) {
    const int64_t retry_s = RetryAfterSeconds(answer->body);
    const int64_t retry_ms = retry_s > 0 ? retry_s * 1000 : kDefaultRetryMs;
    std::lock_guard lock(mu_);
    for (HeldReceipt& held : held_) {
      if (held.receipt.provider == provider) {
        held.retry_at_ms = Now() + retry_ms;
      }
    }
    (void)SaveLocked();
    return Error("provider receipt: its registrar cannot sign now");
  }
  if (auto typed = NoteRelayRefusal(registrar->audience.get(), answer->status, answer->body)) {
    return *typed;
  }
  if (auto payment = RelayAccountPaymentRefusal(answer->status, answer->body)) {
    return *payment; // the paid time ran out: the receipt is renewed once it is paid
  }
  return Error("provider receipt: renewal refused (" + std::to_string(answer->status) + " " + code + ")");
}

void ProviderReceipts::OnRefused(const std::string& provider, const std::string_view code) {
  if (code == kReceiptRevokedCode) {
    if (Drop(provider) && ports_.revoked) {
      ports_.revoked(provider);
    }
    return;
  }
  if (code == "receipt_expired" || code == "invalid_receipt" || code == "receipt_required") {
    if (auto renewed = Renew(provider); !renewed) {
      logging::getLogger("ProviderReceipts").warning << "renewal at " << provider << ": " << renewed.error().message;
    }
  }
}

Roe<void> ProviderReceipts::SaveLocked() const {
  if (profile_data_dir_.empty()) {
    return {};
  }
  if (newer_file_) {
    return Error("provider_receipts.json is a newer app's: not changed");
  }
  std::error_code ec;
  std::filesystem::create_directories(profile_data_dir_, ec);
  return AtomicFileWrite::Write(FilePath(profile_data_dir_).string(), ProviderReceiptsToJson(held_));
}

std::string ProviderReceiptsToJson(const std::vector<HeldReceipt>& held) {
  Object root;
  root.set("schema_version", kFileVersion);
  std::vector<Value> receipts;
  for (const HeldReceipt& entry : held) {
    Object item;
    item.set("receipt", ObjectValue(ProviderReceiptToJson(entry.receipt)));
    item.set("registrar", entry.registrar);
    if (entry.retry_at_ms > 0) {
      item.set("retry_at_ms", entry.retry_at_ms);
    }
    receipts.push_back(ObjectValue(std::move(item)));
  }
  root.set("receipts", makeArray(std::move(receipts)));
  return DumpJson(root);
}

std::optional<std::vector<HeldReceipt>> ProviderReceiptsFromJson(const std::string& text) {
  const auto root = TryParseObject(text);
  if (!root || root->getIf<int64_t>("schema_version").value_or(0) != kFileVersion) {
    return std::nullopt;
  }
  const Array* receipts = root->getArray("receipts");
  if (receipts == nullptr) {
    return std::nullopt;
  }
  std::vector<HeldReceipt> held;
  for (const Value& value : receipts->elements) {
    const Object* item = asObject(value);
    const Object* json = item ? item->getObject("receipt") : nullptr;
    auto receipt = json ? ProviderReceiptFromJson(*json) : Roe<ProviderReceipt>(Error("no receipt"));
    if (!receipt || held.size() >= ProviderReceipts::kMaxProviders ||
        std::any_of(held.begin(), held.end(),
                    [&receipt](const HeldReceipt& h) { return h.receipt.provider == receipt->provider; })) {
      continue;
    }
    held.push_back(HeldReceipt{.receipt = std::move(*receipt),
                               .registrar = item->getString("registrar").value_or(""),
                               .retry_at_ms = item->getIf<int64_t>("retry_at_ms").value_or(0)});
  }
  return held;
}

} // namespace pp::core
