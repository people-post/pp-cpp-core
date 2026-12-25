#include "core/net/RelayRegistrationsWorkflow.h"

#include "core/error/AppError.h"

#include "core/crypto/CryptoConstants.h"
#include "core/net/testing/MockOrgBackendClients.h"
#include "core/crypto/DataKeyVault.h"
#include "core/crypto/ProfileSecretsEngine.h"
#include "core/crypto/RecoverySeed.h"
#include "core/people/IdentityStore.h"
#include "core/people/LinkDeviceCoordinator.h"

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

// Our account on our other relays: registered there with our card, preferred relay or not, again for a
// newer card, near its expiry and after a backoff when it failed; the identity keeps the preferred relay's registration
// only.

constexpr const char kOther[] = "https://b.example/api/relay";
constexpr int64_t kNow = 1'704'067'200'000; // 2024-01-01T00:00:00Z

class CardRecordingClient : public MockRegistrationClient {
public:
  Roe<RegistrationResult> FinishRegistration(const std::string& challenge, const std::string& public_key_b64,
                                             const std::string& nickname, const SignedRelayCommand& signed_finish,
                                             const std::string& kem_public_key_b64, const std::string& kem_binding_b64,
                                             const std::string& peer_id, const std::vector<std::string>& multiaddrs,
                                             const RegistrationPublishOpts& publish) override {
    ++finish_calls;
    events.push_back("finish");
    last_card = publish.account_card;
    if (on_finish) {
      on_finish();
    }
    if (fail) {
      return AppError::Network(Err::Network::ConnectFailed, "relay down");
    }
    if (too_old) {
      return AppError::Auth(Err::Auth::ClientUpgradeRequired, "client_upgrade_required");
    }
    if (refusal) {
      return *refusal;
    }
    auto result =
        MockRegistrationClient::FinishRegistration(challenge, public_key_b64, nickname, signed_finish,
                                                   kem_public_key_b64, kem_binding_b64, peer_id, multiaddrs, publish);
    if (result) {
      result->expires_at = expires_at;
      result->llm_token = llm_key;
      result->registration_id = "reg-" + std::to_string(finish_calls);
      result->receipt = receipt;
    }
    return result;
  }
  Roe<void> RevokeRegistration(const std::string&, const std::string& registration_id,
                               const SignedRelayCommand&) override {
    ++revoke_calls;
    events.push_back("revoke");
    revoked_ids.push_back(registration_id);
    return {};
  }
  std::vector<std::string> revoked_ids;
  bool fail = false;
  /** The relay answers 426 `client_upgrade_required` (this app is too old for it). */
  bool too_old = false;
  /** The relay refuses with this (typed as NoteRelayRefusal types it). */
  std::optional<Error> refusal;
  /** What the relay answers as the backend LLM key (only the org's relay's client keeps one). */
  std::string llm_key;
  /** register/finish's `receipt` (none: the relay issues none). */
  std::optional<Object> receipt;
  std::string expires_at = "2099-01-01T00:00:00.000Z";
  int finish_calls = 0;
  int revoke_calls = 0;
  /** finish / revoke, in the order the relay saw them. */
  std::vector<std::string> events;
  /** Runs inside register/finish (a relay that answers slowly). */
  std::function<void()> on_finish;
  std::optional<Object> last_card;
};

RegistrationPublishOpts CardIssuedAt(int64_t issued_at) {
  Object card;
  card.set("card_version", int64_t{4});
  card.set("issued_at", issued_at);
  return RegistrationPublishOpts{.account_card = card};
}

class RelayRegistrationsWorkflowTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_relay_registrations_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    identity_ = std::make_unique<IdentityStore>(dir_.string(), "test-profile");
    ASSERT_TRUE(static_cast<bool>(identity_->SetDek(ByteVector(kDataEncryptionKeySize, 7))));
    ASSERT_TRUE(static_cast<bool>(identity_->LoadOrCreate()));
    workflow_ = std::make_unique<RelayRegistrationsWorkflow>(*identity_);
    // The retries' clock follows the times the test gives (a wall now in these calls): one timeline, two clocks.
    workflow_->SetMonotonicClockForTest([this]() { return mono_ms_; });
    workflow_->SetRelays({{kOther, client_}});
    workflow_->SetCard([this]() { return card_; });
    workflow_->SetOnRegistered([this](const std::string& origin) { registered_on_.push_back(origin); });
  }
  void TearDown() override {
    workflow_.reset();
    identity_.reset();
    std::filesystem::remove_all(dir_);
  }

  void RegisterOnPreferred() {
    LocalIdentity identity = identity_->Get().value();
    identity.registered = true;
    identity.registration_expires_at = "2099-01-01T00:00:00.000Z";
    identity.registered_backend_url = "https://a.example/api/relay";
    ASSERT_TRUE(static_cast<bool>(identity_->Update(identity)));
  }

  std::filesystem::path dir_;
  std::unique_ptr<IdentityStore> identity_;
  std::shared_ptr<CardRecordingClient> client_ = std::make_shared<CardRecordingClient>();
  RegistrationPublishOpts card_ = CardIssuedAt(1000);
  std::vector<std::string> registered_on_;
  std::unique_ptr<RelayRegistrationsWorkflow> workflow_;
  int64_t mono_ms_ = 0;
  /** The workflow's calls at `now_ms` on both clocks (the retries' monotonic one moves with it). */
  void RunDueAt(const int64_t now_ms) {
    mono_ms_ = now_ms;
    workflow_->RunDue(now_ms);
  }
  bool LostAt(const std::string& origin, const int64_t now_ms) {
    mono_ms_ = now_ms;
    return workflow_->Lost(origin, now_ms);
  }
  std::vector<std::string> DueAt(const int64_t now_ms) {
    mono_ms_ = now_ms;
    return workflow_->Due(now_ms);
  }
};

TEST_F(RelayRegistrationsWorkflowTest, OurRelaysAreRegisteredWithoutAPreferredRegistration) {
  // An account whose own node is its only relay: the preferred relay holds no registration, ours still get one.
  EXPECT_EQ(DueAt(kNow), std::vector<std::string>{kOther});
  RunDueAt(kNow);
  EXPECT_EQ(client_->finish_calls, 1);
  EXPECT_EQ(registered_on_, std::vector<std::string>{kOther});
  EXPECT_FALSE(identity_->Get()->registered) << "the identity keeps the preferred's, which it has not";
}

// A registration at another relay, with none at the preferred relay, makes the profile hold its account: another
// account's import is refused after it. A failed one does not.
TEST_F(RelayRegistrationsWorkflowTest, ARegistrationOnOurRelayMakesTheAccountHeld) {
  client_->fail = true;
  RunDueAt(kNow);
  EXPECT_FALSE(identity_->Get()->account_held) << "no relay took it";
  client_->fail = false;
  RunDueAt(kNow + 24 * 60 * 60 * 1000LL);
  ASSERT_TRUE(workflow_->Registered(kOther));
  EXPECT_FALSE(identity_->Get()->registered) << "the preferred relay holds none";
  EXPECT_TRUE(identity_->Get()->account_held);

  const ByteVector dek(kDataEncryptionKeySize, 7);
  DataKeyVault vault(DataKeyVault::VaultPathForProfile(dir_.string()), dir_.filename().string());
  ASSERT_TRUE(vault.CreateWithDek("device-pin", dek)); // the identity's DEK, as the engine finds it on disk
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(dir_.string()));
  const std::string account_id = identity_->Get()->account_id;
  auto other = LinkDeviceCoordinator::ImportAccount(*identity_, secrets, GenerateRecoverySeed(), kCardIntentFresh,
                                                    "eve", "device-pin");
  ASSERT_FALSE(other);
  EXPECT_EQ(other.error().code, static_cast<int32_t>(Err::Auth::ProfileHoldsOtherAccount));
  ASSERT_TRUE(secrets.Unlock("device-pin")); // locked again after the refusal, as it was found
  EXPECT_EQ(identity_->Get()->account_id, account_id);
  secrets.UnregisterDekConsumer(identity_.get());
  secrets.Shutdown();
}

TEST_F(RelayRegistrationsWorkflowTest, EachOtherRelayGetsOurRegistrationWithOurCard) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_EQ(client_->finish_calls, 1);
  ASSERT_TRUE(client_->last_card);
  EXPECT_EQ(client_->last_card->getIf<int64_t>("issued_at"), 1000);
  EXPECT_TRUE(workflow_->Registered(kOther));
  EXPECT_EQ(registered_on_, std::vector<std::string>({kOther})) << "its push binding may go now";

  const LocalIdentity identity = identity_->Get().value();
  EXPECT_EQ(identity.registered_backend_url, "https://a.example/api/relay") << "the identity keeps the preferred's";
  EXPECT_EQ(identity.registered_card_issued_at, 0);

  RunDueAt(kNow + 1000);
  EXPECT_EQ(client_->finish_calls, 1) << "nothing changed: not again";
}

TEST_F(RelayRegistrationsWorkflowTest, ANewerCardGoesAgain) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  card_ = CardIssuedAt(2000);
  RunDueAt(kNow + 1000);
  ASSERT_EQ(client_->finish_calls, 2);
  EXPECT_EQ(client_->last_card->getIf<int64_t>("issued_at"), 2000);
}

TEST_F(RelayRegistrationsWorkflowTest, ARegistrationNearItsEndIsRenewed) {
  RegisterOnPreferred();
  client_->expires_at = "2024-01-10T00:00:00.000Z"; // within 14 days of kNow
  RunDueAt(kNow);
  RunDueAt(kNow + 1000);
  EXPECT_EQ(client_->finish_calls, 2);
}

// The relay's paid time caps the registration: a renewal answers the same end. It is due for its end again only after
// a pause, not at every run; a newer card still goes at once, and an end that moves puts it back on the usual rule.
TEST_F(RelayRegistrationsWorkflowTest, ARegistrationWhoseEndDidNotMoveIsAskedAgainAfterAPause) {
  RegisterOnPreferred();
  client_->expires_at = "2024-01-10T00:00:00.000Z"; // within 14 days of kNow
  RunDueAt(kNow);
  RunDueAt(kNow + 1000);
  ASSERT_EQ(client_->finish_calls, 2) << "the renewal that finds the end unmoved";
  const int64_t paused_from = kNow + 1000;
  for (int minute = 1; minute < 6 * 60; ++minute) {
    RunDueAt(paused_from + minute * 60'000);
  }
  EXPECT_EQ(client_->finish_calls, 2) << "not renewed at every run";

  card_ = CardIssuedAt(2000);
  RunDueAt(paused_from + 6 * 60 * 60'000 - 1);
  EXPECT_EQ(client_->finish_calls, 3) << "a newer card still goes";

  const int64_t again_from = paused_from + 6 * 60 * 60'000 - 1;
  RunDueAt(again_from + RelayRegistrationsWorkflow::kUnmovedRetryMs - 1);
  EXPECT_EQ(client_->finish_calls, 3) << "that answer was unmoved too: paused again";

  client_->expires_at = "2024-03-01T00:00:00.000Z"; // paid meanwhile
  RunDueAt(again_from + RelayRegistrationsWorkflow::kUnmovedRetryMs);
  EXPECT_EQ(client_->finish_calls, 4) << "asked again after the pause";
  RunDueAt(again_from + RelayRegistrationsWorkflow::kUnmovedRetryMs + 1000);
  EXPECT_EQ(client_->finish_calls, 4) << "the end moved: far from it now";
}

TEST_F(RelayRegistrationsWorkflowTest, AFailureIsTriedAgainAfterABackoffThatDoubles) {
  RegisterOnPreferred();
  client_->fail = true;
  RunDueAt(kNow);
  EXPECT_FALSE(workflow_->Registered(kOther));
  RunDueAt(kNow + RelayRegistrationsWorkflow::kFirstRetryMs - 1);
  EXPECT_EQ(client_->finish_calls, 1);
  RunDueAt(kNow + RelayRegistrationsWorkflow::kFirstRetryMs);
  EXPECT_EQ(client_->finish_calls, 2);
  const int64_t second = kNow + RelayRegistrationsWorkflow::kFirstRetryMs;
  RunDueAt(second + 2 * RelayRegistrationsWorkflow::kFirstRetryMs - 1);
  EXPECT_EQ(client_->finish_calls, 2);
  client_->fail = false;
  RunDueAt(second + 2 * RelayRegistrationsWorkflow::kFirstRetryMs);
  EXPECT_EQ(client_->finish_calls, 3);
  EXPECT_TRUE(workflow_->Registered(kOther));
}

// The wait before trying again is measured on the monotonic clock: the wall clock set back a day (or forward) neither
// holds the retry for a day nor brings it early.
TEST_F(RelayRegistrationsWorkflowTest, TheBackoffDoesNotMoveWithTheWallClock) {
  RegisterOnPreferred();
  client_->fail = true;
  RunDueAt(kNow);
  ASSERT_EQ(client_->finish_calls, 1);
  constexpr int64_t kDayMs = 24 * 60 * 60 * 1000;
  mono_ms_ = kNow + 1000;
  workflow_->RunDue(kNow + kDayMs); // the wall clock jumped forward a day, a second went by
  EXPECT_EQ(client_->finish_calls, 1) << "still within the backoff";
  client_->fail = false;
  mono_ms_ = kNow + RelayRegistrationsWorkflow::kFirstRetryMs;
  workflow_->RunDue(kNow - kDayMs); // and back two days: the backoff has passed all the same
  EXPECT_EQ(client_->finish_calls, 2);
  EXPECT_TRUE(workflow_->Registered(kOther));
}

TEST_F(RelayRegistrationsWorkflowTest, RevokeAllRemovesUsFromEachRelay) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  workflow_->RevokeAll();
  EXPECT_EQ(client_->revoke_calls, 1);
  EXPECT_EQ(client_->revoked_ids, std::vector<std::string>{"reg-1"}) << "the registration it answered";
  EXPECT_FALSE(workflow_->Registered(kOther));
}

// A revoke names the registration the relay answered last — kept across a restart too.
TEST_F(RelayRegistrationsWorkflowTest, ARevokeNamesTheRegistrationItRemoves) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  card_ = CardIssuedAt(2000);
  RunDueAt(kNow + 1000); // renewed: the relay answers its id again
  ASSERT_TRUE(static_cast<bool>(workflow_->Revoke(kOther)));
  EXPECT_EQ(client_->revoked_ids, std::vector<std::string>{"reg-2"});

  RelayRegistrationsWorkflow restarted(*identity_);
  restarted.SetRelays({{kOther, client_,
                        RelayRegistrationRecord{.state = RelayRegistrationRecord::State::Registered,
                                                .expires_at = "2099-01-01T00:00:00.000Z",
                                                .card_issued_at = 2000,
                                                .registration_id = "reg-kept"}}});
  ASSERT_TRUE(static_cast<bool>(restarted.Revoke(kOther)));
  EXPECT_EQ(client_->revoked_ids.back(), "reg-kept");
}

// The inbox's cursor counts in the registration each relay answered last (a fresh one is a new mailbox there).
TEST_F(RelayRegistrationsWorkflowTest, TheRegistrationIdEachRelayAnsweredIsKnown) {
  EXPECT_EQ(workflow_->RegistrationId(kOther), "") << "none answered yet";
  RegisterOnPreferred();
  RunDueAt(kNow);
  EXPECT_EQ(workflow_->RegistrationId(kOther), "reg-1");
  EXPECT_EQ(workflow_->RegistrationId("https://not-ours.example/api/relay"), "");

  RelayRegistrationsWorkflow restarted(*identity_);
  restarted.SetRelays({{kOther, client_,
                        RelayRegistrationRecord{.state = RelayRegistrationRecord::State::Registered,
                                                .expires_at = "2099-01-01T00:00:00.000Z",
                                                .card_issued_at = 1000,
                                                .registration_id = "reg-kept"}}});
  EXPECT_EQ(restarted.RegistrationId(kOther), "reg-kept") << "kept across a restart";
}

// A relay of ours that answers not_registered while it held our registration is registered on again at once; lost again
// soon after, after a backoff that doubles.
TEST_F(RelayRegistrationsWorkflowTest, ALostRegistrationIsMadeAgainWithABackoff) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_EQ(client_->finish_calls, 1);

  ASSERT_TRUE(LostAt(kOther, kNow + 1000));
  EXPECT_FALSE(workflow_->Registered(kOther));
  RunDueAt(kNow + 1000);
  EXPECT_EQ(client_->finish_calls, 2) << "due at once";

  ASSERT_TRUE(LostAt(kOther, kNow + 2000));
  RunDueAt(kNow + 2000 + RegistrationLossBackoff::kFirstMs - 1);
  EXPECT_EQ(client_->finish_calls, 2) << "lost again soon after: after the backoff";
  RunDueAt(kNow + 2000 + RegistrationLossBackoff::kFirstMs);
  EXPECT_EQ(client_->finish_calls, 3);

  const int64_t third = kNow + 3000 + RegistrationLossBackoff::kFirstMs;
  ASSERT_TRUE(LostAt(kOther, third));
  RunDueAt(third + 2 * RegistrationLossBackoff::kFirstMs - 1);
  EXPECT_EQ(client_->finish_calls, 3) << "the backoff doubles";
  RunDueAt(third + 2 * RegistrationLossBackoff::kFirstMs);
  EXPECT_EQ(client_->finish_calls, 4);
}

// Not for a relay leaving our list, nor one where we hold no registration.
TEST_F(RelayRegistrationsWorkflowTest, NoHealForALeavingOrUnregisteredRelay) {
  EXPECT_FALSE(LostAt(kOther, kNow)) << "never registered there";
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_TRUE(static_cast<bool>(workflow_->Revoke(kOther)));
  EXPECT_FALSE(LostAt(kOther, kNow + 1000)) << "leaving";
  RunDueAt(kNow + 1000);
  EXPECT_EQ(client_->finish_calls, 1);
  EXPECT_FALSE(LostAt("https://not-ours.example/api/relay", kNow + 1000));
}

TEST_F(RelayRegistrationsWorkflowTest, ARelayStillListedKeepsWhatItAnswered) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  workflow_->SetRelays({{kOther, client_}, {"https://c.example/api/relay", std::make_shared<CardRecordingClient>()}});
  EXPECT_TRUE(workflow_->Registered(kOther));
  EXPECT_EQ(DueAt(kNow + 1000), std::vector<std::string>({"https://c.example/api/relay"}));
}

// The backend LLM key is the org's: when the org's relay is another of ours (the user prefers another), the key it
// answers with is the identity's; another relay's client answers with none (HttpRegistrationClient).
TEST_F(RelayRegistrationsWorkflowTest, TheOrgsRelayAsAnotherOfOursKeepsTheBackendLlmKey) {
  RegisterOnPreferred();
  client_->llm_key = "brf_llm_org";
  RunDueAt(kNow);
  EXPECT_EQ(identity_->Get().value().backend_llm_api_key.Reveal(), "brf_llm_org");
}

TEST_F(RelayRegistrationsWorkflowTest, ARelayWithoutAKeyLeavesTheIdentitysAlone) {
  RegisterOnPreferred();
  LocalIdentity identity = identity_->Get().value();
  identity.backend_llm_api_key = std::string("brf_llm_kept");
  ASSERT_TRUE(static_cast<bool>(identity_->Update(identity)));
  RunDueAt(kNow);
  EXPECT_EQ(identity_->Get().value().backend_llm_api_key.Reveal(), "brf_llm_kept");
}

// A relay that issues provider receipts answers one with the registration: it goes to be kept, with the relay it came
// from (the receipt is renewed there); a relay that issues none gives nothing.
TEST_F(RelayRegistrationsWorkflowTest, AReceiptARelayAnsweredGoesToBeKept) {
  RegisterOnPreferred();
  std::vector<std::pair<std::string, Object>> receipts;
  workflow_->SetOnReceipt(
      [&receipts](const std::string& origin, const Object& receipt) { receipts.emplace_back(origin, receipt); });
  RunDueAt(kNow);
  EXPECT_TRUE(receipts.empty()) << "no receipt answered";

  Object receipt;
  receipt.set("receipt_version", int64_t{1});
  client_->receipt = receipt;
  card_ = CardIssuedAt(2000); // a newer card registers again
  RunDueAt(kNow + 1000);
  ASSERT_EQ(receipts.size(), 1u);
  EXPECT_FALSE(receipts[0].first.empty());
  EXPECT_EQ(receipts[0].second.getIf<int64_t>("receipt_version"), 1);
}

// What each relay answered is kept (My relays shows it after a restart) and given back at the next start: a relay
// that holds our registration for the current card is not asked again.
TEST_F(RelayRegistrationsWorkflowTest, EachAnswerIsReportedToKeep) {
  RegisterOnPreferred();
  std::vector<RelayRegistrationRecord> records;
  workflow_->SetOnResult(
      [&records](const std::string&, const RelayRegistrationRecord& record) { records.push_back(record); });
  client_->fail = true;
  RunDueAt(kNow);
  client_->fail = false;
  RunDueAt(kNow + RelayRegistrationsWorkflow::kFirstRetryMs);
  ASSERT_EQ(records.size(), 2u);
  EXPECT_EQ(records[0].state, RelayRegistrationRecord::State::Failed);
  EXPECT_EQ(records[0].reason, kRegistrationUnreachable) << "a code the page words, not the error's text";
  EXPECT_EQ(records[1].state, RelayRegistrationRecord::State::Registered);
  EXPECT_EQ(records[1].expires_at, "2099-01-01T00:00:00.000Z");
  EXPECT_EQ(records[1].card_issued_at, 1000);
}

// Another relay of ours newer than this app (426 `client_upgrade_required`): its row says it needs a newer version of
// the app, in a code the page words; nothing else is blocked.
TEST_F(RelayRegistrationsWorkflowTest, ARelayNeedingANewerAppSaysSo) {
  RegisterOnPreferred();
  std::vector<RelayRegistrationRecord> records;
  workflow_->SetOnResult(
      [&records](const std::string&, const RelayRegistrationRecord& record) { records.push_back(record); });
  client_->too_old = true;
  RunDueAt(kNow);
  ASSERT_EQ(records.size(), 1u);
  EXPECT_EQ(records[0].state, RelayRegistrationRecord::State::Failed);
  EXPECT_EQ(records[0].reason, kRegistrationUpgrade);
  EXPECT_TRUE(registered_on_.empty());
}

// A refusal asking again will not change (this app too old there, the relay too old for it, another identity) is
// asked again once a day, not on the minute backoff.
TEST_F(RelayRegistrationsWorkflowTest, APermanentRefusalIsAskedAgainOnceADay) {
  RegisterOnPreferred();
  for (const Error& refusal : {AppError::Auth(Err::Auth::ClientUpgradeRequired, "426"),
                               AppError::Auth(Err::Auth::RelayUpgradeRequired, "relay_upgrade_required"),
                               AppError::Auth(Err::Auth::WrongAudience, "wrong_audience")}) {
    workflow_->MakeDue(kOther);
    client_->refusal = refusal;
    const int before = client_->finish_calls;
    RunDueAt(kNow);
    EXPECT_EQ(client_->finish_calls, before + 1);
    RunDueAt(kNow + RelayRegistrationsWorkflow::kMaxRetryMs);
    RunDueAt(kNow + RelayRegistrationsWorkflow::kRefusedRetryMs - 1);
    EXPECT_EQ(client_->finish_calls, before + 1) << refusal.message << ": not before a day";
    RunDueAt(kNow + RelayRegistrationsWorkflow::kRefusedRetryMs);
    EXPECT_EQ(client_->finish_calls, before + 2) << refusal.message;
  }
  client_->refusal.reset();
  workflow_->MakeDue(kOther);
  RunDueAt(kNow);
  EXPECT_TRUE(workflow_->Registered(kOther));
}

// A relay older than this app, and a relay that did not take our card, each say so in their own code.
TEST_F(RelayRegistrationsWorkflowTest, ARelayOlderThanThisAppOrRefusingOurCardSaysWhich) {
  RegisterOnPreferred();
  std::vector<RelayRegistrationRecord> records;
  workflow_->SetOnResult(
      [&records](const std::string&, const RelayRegistrationRecord& record) { records.push_back(record); });
  client_->refusal = AppError::Auth(Err::Auth::RelayUpgradeRequired, "relay_upgrade_required");
  RunDueAt(kNow);
  ASSERT_EQ(records.size(), 1u);
  EXPECT_EQ(records[0].reason, kRegistrationRelayUpgrade);
  workflow_->MakeDue(kOther);
  client_->refusal = AppError::Auth(Err::Auth::AccountCardRefused, "invalid_account_card");
  RunDueAt(kNow);
  ASSERT_EQ(records.size(), 2u);
  EXPECT_EQ(records[1].reason, kRegistrationCard);
}

TEST_F(RelayRegistrationsWorkflowTest, ARegistrationKeptFromBeforeTheStartIsNotAskedAgain) {
  RegisterOnPreferred();
  RelayRegistrationsWorkflow restarted(*identity_);
  restarted.SetCard([this]() { return card_; });
  restarted.SetRelays({{.origin = kOther,
                        .client = client_,
                        .last = {.state = RelayRegistrationRecord::State::Registered,
                                 .expires_at = "2099-01-01T00:00:00.000Z",
                                 .card_issued_at = 1000}}});
  EXPECT_TRUE(restarted.Registered(kOther)) << "its inbox is polled at once";
  restarted.RunDue(kNow);
  EXPECT_EQ(client_->finish_calls, 0);
  card_ = CardIssuedAt(2000);
  restarted.RunDue(kNow);
  EXPECT_EQ(client_->finish_calls, 1) << "a newer card goes";
}

TEST_F(RelayRegistrationsWorkflowTest, ARelayLeavingTheListIsRevokedThere) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_TRUE(workflow_->Registered(kOther));
  ASSERT_TRUE(static_cast<bool>(workflow_->Revoke(kOther)));
  EXPECT_EQ(client_->revoke_calls, 1);
  EXPECT_FALSE(workflow_->Registered(kOther));
  EXPECT_FALSE(static_cast<bool>(workflow_->Revoke("https://z.example/api/relay")));
}

// A Remove the services did not follow leaves the relay ours: it is registered on again, its push with it.
TEST_F(RelayRegistrationsWorkflowTest, ARelayRejoinedAfterARevokeIsRegisteredOnAgain) {
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_TRUE(static_cast<bool>(workflow_->Revoke(kOther)));
  workflow_->SetRelays({{kOther, client_}}); // the old list, kept: still leaving
  EXPECT_TRUE(DueAt(kNow).empty());
  workflow_->Rejoin(kOther);
  EXPECT_EQ(DueAt(kNow), std::vector<std::string>({kOther}));
  registered_on_.clear();
  RunDueAt(kNow);
  EXPECT_TRUE(workflow_->Registered(kOther));
  EXPECT_EQ(registered_on_, std::vector<std::string>({kOther}));
}

TEST_F(RelayRegistrationsWorkflowTest, ARelayRemovedWhileItRegistersIsRevokedAfterAndItsAnswerDropped) {
  // My relays' Remove while the timer's run registers there for a newer card: the answer is dropped (no push bound
  // there) and the revoke reaches the relay after the registration, so ours does not outlive the removal.
  RegisterOnPreferred();
  RunDueAt(kNow);
  ASSERT_TRUE(workflow_->Registered(kOther));
  card_ = CardIssuedAt(2000);
  std::promise<void> entered;
  std::promise<void> release;
  std::shared_future<void> released = release.get_future().share();
  client_->on_finish = [&entered, released]() {
    entered.set_value();
    released.wait();
  };
  std::thread run([this]() { RunDueAt(kNow + 1000); });
  entered.get_future().wait();
  auto revoke = std::async(std::launch::async, [this]() { return workflow_->Revoke(kOther); });
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (workflow_->Registered(kOther) && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_FALSE(workflow_->Registered(kOther)) << "leaving from the call on";
  release.set_value();
  run.join();
  ASSERT_TRUE(static_cast<bool>(revoke.get()));
  EXPECT_EQ(client_->events, (std::vector<std::string>{"finish", "finish", "revoke"}));
  EXPECT_EQ(registered_on_, std::vector<std::string>({kOther})) << "only the first registration binds push there";
  EXPECT_FALSE(workflow_->Registered(kOther));
  EXPECT_TRUE(DueAt(kNow + 2000).empty()) << "a relay leaving is not registered on again";
}

TEST_F(RelayRegistrationsWorkflowTest, CloseWaitsForARunInProgressAndNothingRunsAfter) {
  // The profile closes (Shutdown, a reset) while the timer's run registers: Close returns once that run ended, and a
  // run queued before it then does nothing — the identity it would read is about to go.
  RegisterOnPreferred();
  std::promise<void> entered;
  std::promise<void> release;
  std::shared_future<void> released = release.get_future().share();
  client_->on_finish = [&entered, released]() {
    entered.set_value();
    released.wait();
  };
  std::thread run([this]() { RunDueAt(kNow); });
  entered.get_future().wait();
  auto closed = std::async(std::launch::async, [this]() { workflow_->Close(); });
  EXPECT_EQ(closed.wait_for(std::chrono::milliseconds(100)), std::future_status::timeout) << "Close waits for the run";
  release.set_value();
  run.join();
  closed.get();
  client_->on_finish = nullptr;
  card_ = CardIssuedAt(2000);
  EXPECT_TRUE(DueAt(kNow).empty());
  RunDueAt(kNow + 1000);
  workflow_->RevokeAll();
  EXPECT_FALSE(static_cast<bool>(workflow_->Revoke(kOther)));
  EXPECT_EQ(client_->events, (std::vector<std::string>{"finish"})) << "nothing is asked once closed";
}

} // namespace
} // namespace pp::core
