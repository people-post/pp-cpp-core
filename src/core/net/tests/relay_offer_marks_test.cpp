// The newest offer seen of each relay (pp-specs NODE_RELAY_RECORDS.md § Giving a relay its offer): an offer older than
// one seen is not taken, and is told apart from no offer (free); only an offer that verified moves a mark, and the
// marks are kept across a restart.

#include "core/net/RelayOfferMarks.h"
#include "core/net/RelayPayment.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "common/AtomicFileWrite.h"
#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::World;
namespace fs = std::filesystem;

/** The owner's offer to friends at `issued_at`, at `price`. */
RelayOffer OfferAt(const int64_t issued_at, const uint64_t price) {
  RelayOffer offer{.provider = World().provider.account_id,
                   .relay_id = World().relay_id,
                   .retention_days = 7,
                   .max_records = 1000,
                   .max_bytes = 16777216,
                   .price_minor = price,
                   .issued_at = issued_at};
  offer.ext = WithRelayPayTo({}, RelayPayTo{.network_id = "pp-testnet", .account = 1042}).value();
  return SignRelayOffer(offer, World().provider.Signer()).value();
}

class RelayOfferMarksTest : public ::testing::Test {
protected:
  void TearDown() override { fs::remove_all(dir_); }

  Roe<RelayOffersAnswer> Read(const std::vector<RelayOffer>& offers, RelayOfferMarks& marks) const {
    return ReadRelayOffersAnswer(RelayOffersToJson(offers), World().relay_id, World().provider.account_id,
                                 World().provider.typed_key_b64, marks);
  }

  fs::path dir_ = fs::temp_directory_path() / ("relay_offer_marks_" + std::to_string(std::random_device{}()));
  const RelayOffer earlier_ = OfferAt(kReceiptNowMs, 1000);
  const RelayOffer newer_ = OfferAt(kReceiptNowMs + kReceiptMinuteMs, 2500000);
};

TEST_F(RelayOfferMarksTest, AnOfferOlderThanOneSeenIsNotTakenAndIsNotReadAsFree) {
  RelayOfferMarks marks(dir_.string());
  marks.Load();
  const auto first = Read({newer_}, marks);
  ASSERT_TRUE(first) << first.error().message;
  EXPECT_EQ(first->offers, std::vector<RelayOffer>{newer_});
  EXPECT_TRUE(first->older_than_seen.empty());
  EXPECT_EQ(marks.Newest(World().relay_id, RelayOfferWho::Friends), newer_.issued_at);

  const auto replayed = Read({earlier_}, marks);
  ASSERT_TRUE(replayed) << replayed.error().message;
  EXPECT_TRUE(replayed->offers.empty()) << "the earlier price is not taken";
  EXPECT_EQ(replayed->older_than_seen, std::vector<RelayOfferWho>{RelayOfferWho::Friends})
      << "and it is told apart from no offer, which is free";
  EXPECT_EQ(marks.Newest(World().relay_id, RelayOfferWho::Friends), newer_.issued_at) << "the mark stays";

  const auto again = Read({newer_}, marks);
  EXPECT_EQ(again->offers, std::vector<RelayOffer>{newer_}) << "the newest seen, served again, is taken";

  const auto none = Read({}, marks);
  EXPECT_TRUE(none->offers.empty());
  EXPECT_TRUE(none->older_than_seen.empty()) << "a relay that serves no offer is its own word: free";
}

TEST_F(RelayOfferMarksTest, WithoutMarksAnOlderOfferReadsAsBefore) {
  const auto read = ReadRelayOffersAnswer(RelayOffersToJson({earlier_}), World().relay_id, World().provider.account_id,
                                          World().provider.typed_key_b64);
  ASSERT_TRUE(read);
  EXPECT_EQ(read->offers, std::vector<RelayOffer>{earlier_}) << "the form without marks reads as it did";
  EXPECT_TRUE(read->older_than_seen.empty());
}

TEST_F(RelayOfferMarksTest, OnlyAnOfferThatVerifiedMovesAMark) {
  RelayOfferMarks marks(dir_.string());
  ASSERT_TRUE(Read({earlier_}, marks));
  RelayOffer forged = newer_;
  forged.issued_at += kReceiptMinuteMs; // the signature no longer holds
  const RelayOffer by_another =
      SignRelayOffer(OfferAt(kReceiptNowMs + 2 * kReceiptMinuteMs, 1), World().other.Signer()).value();
  for (const RelayOffer& offer : {forged, by_another}) {
    const auto read = Read({offer}, marks);
    ASSERT_TRUE(read);
    EXPECT_TRUE(read->offers.empty());
    EXPECT_EQ(marks.Newest(World().relay_id, RelayOfferWho::Friends), earlier_.issued_at);
  }
  EXPECT_EQ(Read({earlier_}, marks)->offers, std::vector<RelayOffer>{earlier_})
      << "an offer that did not verify raised no mark against the owner's own";
}

TEST_F(RelayOfferMarksTest, AnOfferDatedFarAheadMovesNoMark) {
  int64_t now = kReceiptNowMs;
  RelayOfferMarks marks("", [&now] { return now; });
  ASSERT_TRUE(Read({earlier_}, marks));
  const RelayOffer ahead = OfferAt(kReceiptNowMs + 60 * kReceiptMinuteMs, 1);
  const auto read = Read({ahead}, marks);
  ASSERT_TRUE(read);
  EXPECT_EQ(marks.Newest(World().relay_id, RelayOfferWho::Friends), earlier_.issued_at)
      << "more than five minutes ahead of the reader's clock: no mark";
  EXPECT_EQ(Read({newer_}, marks)->offers, std::vector<RelayOffer>{newer_}) << "the owner's later offer is still taken";
  const RelayOffer within = OfferAt(kReceiptNowMs + 5 * kReceiptMinuteMs, 1);
  ASSERT_TRUE(Read({within}, marks));
  EXPECT_EQ(marks.Newest(World().relay_id, RelayOfferWho::Friends), within.issued_at) << "five minutes ahead moves it";
}

TEST_F(RelayOfferMarksTest, TheMarksAreKeptAcrossARestart) {
  {
    RelayOfferMarks marks(dir_.string());
    marks.Load();
    ASSERT_TRUE(Read({newer_}, marks));
  }
  RelayOfferMarks again(dir_.string());
  again.Load();
  EXPECT_EQ(again.Newest(World().relay_id, RelayOfferWho::Friends), newer_.issued_at);
  const auto replayed = Read({earlier_}, again);
  EXPECT_TRUE(replayed->offers.empty());
  EXPECT_EQ(replayed->older_than_seen, std::vector<RelayOfferWho>{RelayOfferWho::Friends});
}

TEST_F(RelayOfferMarksTest, TheFileReadsBackAndANewerAppsFileIsKeptAndNotWritten) {
  const std::vector<RelayOfferMark> kept{
      {.relay_id = World().relay_id, .who = RelayOfferWho::Friends, .issued_at = kReceiptNowMs}};
  EXPECT_EQ(RelayOfferMarksFromJson(RelayOfferMarksToJson(kept)), kept);

  fs::create_directories(dir_);
  const std::string newer = R"({"schema_version":2,"marks":[]})";
  ASSERT_TRUE(pp::AtomicFileWrite::Write((dir_ / "relay_offer_marks.json").string(), newer));
  RelayOfferMarks marks(dir_.string());
  marks.Load();
  ASSERT_TRUE(Read({newer_}, marks));
  std::ifstream in(dir_ / "relay_offer_marks.json");
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  EXPECT_EQ(text, newer);
}

TEST_F(RelayOfferMarksTest, AtMostKMaxMarksAreKeptTheOneNotedLongestAgoGoes) {
  RelayOfferMarks marks("");
  std::vector<RelayOffer> offers;
  for (size_t i = 0; i <= RelayOfferMarks::kMaxMarks; ++i) {
    RelayOffer offer = earlier_;
    std::vector<uint8_t> raw(32, 0);
    raw[0] = static_cast<uint8_t>(i & 0xFF);
    raw[1] = static_cast<uint8_t>(i >> 8);
    offer.relay_id = RelayId::FromRaw(raw).value();
    offers.push_back(offer);
  }
  marks.Note(std::vector<RelayOffer>(offers.begin(), offers.end() - 1));
  ASSERT_EQ(marks.Marks().size(), RelayOfferMarks::kMaxMarks);
  marks.Note({offers.front()}); // the first relay's offer read again, unchanged: noted now
  marks.Note({offers.back()});
  EXPECT_EQ(marks.Marks().size(), RelayOfferMarks::kMaxMarks);
  EXPECT_TRUE(marks.Newest(offers.front().relay_id, RelayOfferWho::Friends)) << "read again, so not the oldest noted";
  EXPECT_FALSE(marks.Newest(offers[1].relay_id, RelayOfferWho::Friends)) << "noted longest ago";
  EXPECT_TRUE(marks.Newest(offers.back().relay_id, RelayOfferWho::Friends));
}

} // namespace
} // namespace pp::core
