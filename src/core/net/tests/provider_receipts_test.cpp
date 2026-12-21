// The account's provider receipts, the client side (pp-specs PROVIDER_RECEIPT.md): the newest per provider kept from
// register/finish, renewed with two days left at the registrar it came from, dropped when it ends or its provider
// revokes the account; a registrar that cannot sign is asked again later.
#include "core/net/ProviderReceipts.h"
#include "core/net/OurRelaysStore.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace {

using namespace pp::core;
using pp::core::test::kReceiptDayMs;
using pp::core::test::kReceiptNowMs;
using pp::core::test::SeededKey;
namespace fs = std::filesystem;

class FakeRegistrar : public IRelayTransport, public IRelayAudience {
public:
  Roe<RelayAnswer> Call(std::string_view op, const Object& body) override {
    calls.emplace_back(std::string(op), body);
    return answer;
  }
  Roe<std::string> PeerId() override { return std::string("QmRegistrar"); }
  void Refused(const std::string& code) override { refused.push_back(code); }

  RelayAnswer answer{.status = 500, .body = "{}"};
  std::vector<std::pair<std::string, Object>> calls;
  std::vector<std::string> refused;
};

class ProviderReceiptsTest : public ::testing::Test {
protected:
  void TearDown() override { fs::remove_all(dir_); }

  ProviderReceipts::Ports Ports() {
    ProviderReceipts::Ports ports;
    ports.account_id = [this] { return me_.account_id; };
    ports.sign = me_.Signer();
    ports.registrar = [this](const std::string& name) -> std::optional<ProviderRegistrar> {
      asked_.push_back(name);
      return ProviderRegistrar{.transport = registrar_, .audience = registrar_};
    };
    ports.revoked = [this](const std::string& provider) { revoked_.push_back(provider); };
    ports.now_ms = [this] { return now_; };
    return ports;
  }

  /** A receipt the provider signs for `account` at `issued_at`. */
  Object Receipt(const std::string& account, const int64_t issued_at,
                 const std::vector<std::string>& services = {}) const {
    return ProviderReceiptToJson(
        IssueProviderReceipt(
            ProviderReceiptTerms{
                .provider = provider_.account_id, .account_id = account, .services = services, .issued_at = issued_at},
            provider_.Signer())
            .value());
  }

  std::string Answer(const Object& receipt) const {
    Object body;
    body.set("receipt", ObjectValue(receipt));
    return DumpJson(body);
  }

  fs::path dir_ = fs::temp_directory_path() / ("provider_receipts_" + std::to_string(std::random_device{}()));
  SeededKey provider_ = SeededKey::Of("provider", 0x21);
  SeededKey me_ = SeededKey::Of("account", 0x22);
  SeededKey other_ = SeededKey::Of("other", 0x24);
  std::shared_ptr<FakeRegistrar> registrar_ = std::make_shared<FakeRegistrar>();
  std::vector<std::string> asked_;
  std::vector<std::string> revoked_;
  int64_t now_ = kReceiptNowMs;
};

TEST_F(ProviderReceiptsTest, TheNewestReceiptOfThisAccountIsKeptPerProviderAndSurvivesARestart) {
  ProviderReceipts receipts(dir_.string(), Ports());
  receipts.Load();
  EXPECT_FALSE(receipts.Keep(Receipt(other_.account_id, now_), "https://relay.example")) << "another account's receipt";
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_, {"relay"}), "https://relay.example"));
  EXPECT_TRUE(receipts.For(provider_.account_id, "relay"));
  EXPECT_FALSE(receipts.For(provider_.account_id, "egress")) << "not a service it lists";

  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_ - 1000), "https://relay.example"));
  EXPECT_EQ(receipts.Held().at(0).receipt.issued_at, now_) << "an older one does not replace a newer one";

  ProviderReceipts again(dir_.string(), Ports());
  again.Load();
  ASSERT_EQ(again.Held().size(), 1u);
  EXPECT_EQ(again.Held()[0].receipt, receipts.Held()[0].receipt);
  EXPECT_EQ(again.Held()[0].registrar, "https://relay.example");
}

TEST_F(ProviderReceiptsTest, ASweepRenewsAtItsRegistrarWithTwoDaysLeftAndDropsAnEndedOne) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "node-relay:ab"));

  now_ += 5 * kReceiptDayMs - 1;
  receipts.Sweep();
  EXPECT_TRUE(registrar_->calls.empty()) << "more than two days left";

  now_ += 1;
  registrar_->answer = RelayAnswer{.status = 200, .body = Answer(Receipt(me_.account_id, now_))};
  receipts.Sweep();
  ASSERT_EQ(registrar_->calls.size(), 1u);
  EXPECT_EQ(registrar_->calls[0].first, "receipt");
  EXPECT_EQ(registrar_->calls[0].second.getString("account_id"), me_.account_id);
  EXPECT_EQ(registrar_->calls[0].second.getString("audience"), "QmRegistrar") << "signed for its registrar";
  EXPECT_EQ(asked_, std::vector<std::string>{"node-relay:ab"});
  EXPECT_EQ(receipts.Held().at(0).receipt.issued_at, now_) << "the fresh receipt is kept";

  now_ += 7 * kReceiptDayMs;
  registrar_->calls.clear();
  receipts.Sweep();
  EXPECT_TRUE(receipts.Held().empty()) << "it ended";
  EXPECT_TRUE(registrar_->calls.empty());
}

// The registration's paid time (or its 90 days) caps the receipt: a renewal answers the same end. It is final, not
// renewed again on every sweep until it ends.
TEST_F(ProviderReceiptsTest, ARenewalWhoseEndDidNotMoveIsFinal) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "node-relay:ab"));
  const int64_t end = receipts.Held().at(0).receipt.expires_at;

  now_ += 5 * kReceiptDayMs;
  const int64_t left = end - now_;
  registrar_->answer = RelayAnswer{
      .status = 200,
      .body = Answer(ProviderReceiptToJson(IssueProviderReceipt(ProviderReceiptTerms{.provider = provider_.account_id,
                                                                                     .account_id = me_.account_id,
                                                                                     .issued_at = now_,
                                                                                     .lifetime_ms = left},
                                                                provider_.Signer())
                                               .value()))};
  receipts.Sweep();
  ASSERT_EQ(registrar_->calls.size(), 1u);
  ASSERT_EQ(receipts.Held().size(), 1u);
  EXPECT_EQ(receipts.Held()[0].receipt.issued_at, now_) << "the renewed receipt is kept";
  EXPECT_EQ(receipts.Held()[0].receipt.expires_at, end);
  EXPECT_EQ(receipts.Held()[0].retry_at_ms, end) << "final until it ends";

  for (int i = 0; i < 10; ++i) {
    now_ += 60 * 60 * 1000;
    receipts.Sweep();
  }
  EXPECT_EQ(registrar_->calls.size(), 1u) << "not renewed again";

  ProviderReceipts again(dir_.string(), Ports());
  again.Load();
  EXPECT_EQ(again.Held().at(0).retry_at_ms, end) << "kept across a restart";

  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "node-relay:ab"));
  EXPECT_EQ(receipts.Held()[0].retry_at_ms, 0) << "a receipt that moves the end is renewed as usual";
}

// register/finish answering a receipt with the same end (the registration is capped too) is final as well.
TEST_F(ProviderReceiptsTest, ARegistrationsReceiptWithTheSameEndIsFinal) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "node-relay:ab"));
  const int64_t end = receipts.Held().at(0).receipt.expires_at;
  now_ += 6 * kReceiptDayMs;
  const Object same_end =
      ProviderReceiptToJson(IssueProviderReceipt(ProviderReceiptTerms{.provider = provider_.account_id,
                                                                      .account_id = me_.account_id,
                                                                      .issued_at = now_,
                                                                      .lifetime_ms = end - now_},
                                                 provider_.Signer())
                                .value());
  ASSERT_TRUE(receipts.Keep(same_end, "node-relay:ab"));
  EXPECT_EQ(receipts.Held().at(0).retry_at_ms, end);
  receipts.Sweep();
  EXPECT_TRUE(registrar_->calls.empty()) << "not renewed before it ends";
}

// A renewal that moves the end leaves the receipt to the usual rule.
TEST_F(ProviderReceiptsTest, ARenewalThatMovesTheEndIsRenewedAgainWhenDue) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "node-relay:ab"));
  now_ += 5 * kReceiptDayMs;
  registrar_->answer = RelayAnswer{.status = 200, .body = Answer(Receipt(me_.account_id, now_))};
  receipts.Sweep();
  ASSERT_EQ(receipts.Held().size(), 1u);
  EXPECT_EQ(receipts.Held()[0].retry_at_ms, 0);
}

TEST_F(ProviderReceiptsTest, ARevokeDropsItAndTellsTheAppAnUnavailableRegistrarIsAskedLater) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "https://relay.example"));
  now_ += 5 * kReceiptDayMs;

  registrar_->answer =
      RelayAnswer{.status = 503, .body = R"({"error":"later","code":"registrar_unavailable","retry_after_s":600})"};
  EXPECT_FALSE(receipts.Renew(provider_.account_id));
  ASSERT_EQ(receipts.Held().size(), 1u) << "the current one is kept while it lasts";
  EXPECT_EQ(receipts.Held()[0].retry_at_ms, now_ + 600000);
  registrar_->calls.clear();
  receipts.Sweep();
  EXPECT_TRUE(registrar_->calls.empty()) << "not asked before its retry_after_s";

  now_ += 600000;
  registrar_->answer = RelayAnswer{.status = 403, .body = R"({"error":"revoked","code":"receipt_revoked"})"};
  receipts.Sweep();
  EXPECT_TRUE(receipts.Held().empty());
  EXPECT_EQ(revoked_, std::vector<std::string>{provider_.account_id}) << "its services go";
}

TEST_F(ProviderReceiptsTest, AServicesRefusalRevokesOrRenewsAndNotRegisteredDropsIt) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "https://relay.example"));

  registrar_->answer = RelayAnswer{.status = 200, .body = Answer(Receipt(me_.account_id, now_ + 1000))};
  receipts.OnRefused(provider_.account_id, "invalid_receipt");
  EXPECT_EQ(registrar_->calls.size(), 1u) << "renewed";
  EXPECT_EQ(receipts.Held().at(0).receipt.issued_at, now_ + 1000);

  registrar_->answer = RelayAnswer{.status = 404, .body = R"({"error":"gone","code":"not_registered"})"};
  EXPECT_FALSE(receipts.Renew(provider_.account_id));
  EXPECT_TRUE(receipts.Held().empty()) << "the registration it extended has ended";
  EXPECT_TRUE(revoked_.empty()) << "not a revoke";

  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_ + 2000), "https://relay.example"));
  receipts.OnRefused(provider_.account_id, "receipt_revoked");
  EXPECT_TRUE(receipts.Held().empty());
  EXPECT_EQ(revoked_, std::vector<std::string>{provider_.account_id});
}

// A priced relay whose paid time ran out refuses the renewal with 402 payment_required: "pay", not "unreachable".
TEST_F(ProviderReceiptsTest, ARenewalAtAPricedRelayWithNoPaidTimeAsksForPayment) {
  ProviderReceipts receipts(dir_.string(), Ports());
  ASSERT_TRUE(receipts.Keep(Receipt(me_.account_id, now_), "https://relay.example"));
  registrar_->answer = RelayAnswer{.status = 402, .body = R"({"error":"pay","code":"payment_required"})"};
  const auto renewed = receipts.Renew(provider_.account_id);
  ASSERT_FALSE(renewed);
  EXPECT_EQ(RelayRegistrationFailureCode(renewed.error()), kRegistrationPayment);
  EXPECT_EQ(receipts.Held().size(), 1u) << "the current one is kept while it lasts";
}

TEST_F(ProviderReceiptsTest, ANewerAppsFileIsKeptAndNotWritten) {
  fs::create_directories(dir_);
  {
    std::ofstream out(dir_ / "provider_receipts.json");
    out << R"({"schema_version":2,"receipts":[]})";
  }
  ProviderReceipts receipts(dir_.string(), Ports());
  receipts.Load();
  EXPECT_TRUE(receipts.Held().empty());
  EXPECT_FALSE(receipts.Keep(Receipt(me_.account_id, now_), "https://relay.example")) << "changes are refused";
  std::ifstream in(dir_ / "provider_receipts.json");
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  EXPECT_NE(text.find("\"schema_version\":2"), std::string::npos);
}

} // namespace
