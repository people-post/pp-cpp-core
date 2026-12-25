// The recovery seed and its phrase: BIP-0039 words for the seed itself, and what it derives. What it derives is
// frozen: pp-specs vectors/recovery_seed_vectors.json (PP_WRITE_RECOVERY_SEED_VECTORS=<path> writes a fresh one).
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/HybridKem.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/RecoveryPhrase.h"
#include "core/crypto/RecoverySeed.h"
#include "core/crypto/internal/HkdfPrk.h"

#include "crypto/PeerId.h"

#include "common/ValueJson.h"
#include "core/base/testing/VectorFile.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <set>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

ByteVector Filled(uint8_t byte) {
  return ByteVector(kRecoverySeedBytes, byte);
}

const test::VectorFile kFile{PP_RECOVERY_SEED_VECTORS_PATH, "PP_WRITE_RECOVERY_SEED_VECTORS"};

// Two nodes' PeerIds, as a claim code carries them.
constexpr const char kNodeA[] = "QmTWkSQAcGsETogTFKrPJ3GzdHG3vP9UwXVyp2HeK9YBvP";
constexpr const char kNodeB[] = "QmZyhSEd95N31Az5Fvr9ZJ9Ugarzy5B1pbFfuUXtxEC9Cv";

/**
 * The retired label `relay-operator` (one operator key for all of an account's nodes, v7.3.0 to v8): no app derives it
 * now, but the vectors keep its outputs and the label is never reused. Derived here as RecoveryKeys did.
 */
ByteVector RetiredRelayOperatorSeed(const ByteVector& seed) {
  const auto prk = ExtractPrk("pp-browser-recovery-v1", seed);
  ByteVector out(32);
  constexpr std::string_view kInfo = "relay-operator";
  if (!prk ||
      crypto_kdf_hkdf_sha256_expand(out.data(), out.size(), kInfo.data(), kInfo.size(), prk->View().data()) != 0) {
    return {};
  }
  return out;
}

/** One seed's case: the seed, its phrase, each label's output and the account it makes. */
pp::common::Object SeedCase(const std::string& name, const ByteVector& seed) {
  const RecoveryKeys keys = DeriveRecoveryKeys(seed).value();
  const auto account = MlDsa::GenerateKeyPairFromSeed(keys.account_ml_dsa_seed).value();
  pp::common::Object derived;
  derived.set("account-ml-dsa", BytesToHex(keys.account_ml_dsa_seed));
  derived.set("account-ml-kem", BytesToHex(keys.account_ml_kem_coins));
  derived.set("locker-key", BytesToHex(keys.locker_key));
  derived.set("locker-signing", BytesToHex(keys.locker_signing_seed));
  derived.set("relay-operator", BytesToHex(RetiredRelayOperatorSeed(seed)));
  pp::common::Object row;
  row.set("name", name);
  row.set("seed_hex", BytesToHex(seed));
  row.set("phrase", EncodeRecoveryPhrase(seed)->Reveal());
  row.set("derived_hex", pp::common::ObjectValue(std::move(derived)));
  row.set("account_id", AccountIdFromMlDsaPublicKey(account.public_key).value());
  return row;
}

/** One node's operator key case: the seed, the node's PeerId, the info label and the operator key's seed. */
pp::common::Object NodeCase(const std::string& name, const ByteVector& seed, const std::string& peer_id) {
  pp::common::Object row;
  row.set("name", name);
  row.set("seed_hex", BytesToHex(seed));
  row.set("peer_id", peer_id);
  row.set("info", "relay-operator:" + peer_id);
  row.set("operator_seed_hex", BytesToHex(DeriveRelayOperatorSeed(seed, peer_id).value()));
  return row;
}

pp::common::Object BuildVectors() {
  ByteVector counting(kRecoverySeedBytes);
  for (size_t i = 0; i < counting.size(); ++i) {
    counting[i] = static_cast<uint8_t>(i);
  }
  pp::common::Object file;
  file.set("description",
           "A recovery seed's derivations (HKDF-SHA256, salt pp-browser-recovery-v1, one info label each; lengths "
           "32, 64, 32, 32, 32): each label's output for fixed seeds, the seed's BIP-0039 phrase and the account the "
           "account-ml-dsa seed makes. The relay-operator label (one operator key for all of an account's nodes) is "
           "used by no app: each node's operator key is in relay_operator_per_node (info relay-operator: and the "
           "node's PeerId as a claim code carries it, 32 bytes). Written by pp-cpp-core's recovery_seed_test.");
  file.set("version", int64_t{1});
  file.set("salt", "pp-browser-recovery-v1");
  std::vector<pp::common::Value> cases = {pp::common::ObjectValue(SeedCase("zeros", Filled(0x00))),
                                          pp::common::ObjectValue(SeedCase("0x42 repeated", Filled(0x42))),
                                          pp::common::ObjectValue(SeedCase("00 01 … 1f", counting))};
  file.set("cases", pp::common::ArrayValue(std::move(cases)));
  std::vector<pp::common::Value> nodes = {
      pp::common::ObjectValue(NodeCase("0x42 repeated, node A", Filled(0x42), kNodeA)),
      pp::common::ObjectValue(NodeCase("0x42 repeated, node B", Filled(0x42), kNodeB)),
      pp::common::ObjectValue(NodeCase("00 01 … 1f, node A", counting, kNodeA))};
  file.set("relay_operator_per_node", pp::common::ArrayValue(std::move(nodes)));
  return file;
}

// BIP-0039 reference vectors for 256-bit entropy (trezor/python-mnemonic vectors.json).
TEST(RecoveryPhraseTest, MatchesTheBip39Vectors) {
  EXPECT_EQ(EncodeRecoveryPhrase(Filled(0x00))->Reveal(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art");
  EXPECT_EQ(EncodeRecoveryPhrase(Filled(0x7f))->Reveal(),
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful "
            "legal winner thank year wave sausage worth title");
  EXPECT_EQ(EncodeRecoveryPhrase(Filled(0x80))->Reveal(),
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic "
            "avoid letter advice cage absurd amount doctor acoustic bless");
  EXPECT_EQ(EncodeRecoveryPhrase(Filled(0xff))->Reveal(),
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote");
}

TEST(RecoveryPhraseTest, ATypedPhraseComesBackAsTheSeed) {
  for (int i = 0; i < 20; ++i) {
    const ByteVector seed = GenerateRecoverySeed();
    const std::string phrase = EncodeRecoveryPhrase(seed).value().Reveal();
    EXPECT_EQ(DecodeRecoveryPhrase(phrase).value(), seed);
  }
  // As people type it: other spacing, capitals, a trailing newline.
  auto typed = DecodeRecoveryPhrase(
      "  Legal winner THANK year wave sausage worth useful\nlegal winner thank year wave "
      "sausage worth useful legal winner thank year wave sausage worth title\n");
  ASSERT_TRUE(typed) << typed.error().message;
  EXPECT_EQ(*typed, Filled(0x7f));
}

TEST(RecoveryPhraseTest, AMistypedPhraseIsRefusedAndSaysWhy) {
  const std::string good = EncodeRecoveryPhrase(Filled(0x7f)).value().Reveal();
  EXPECT_FALSE(DecodeRecoveryPhrase("legal winner thank")) << "too few words";
  auto unknown = DecodeRecoveryPhrase(
      "legal winnar thank year wave sausage worth useful legal winner thank year wave "
      "sausage worth useful legal winner thank year wave sausage worth title");
  ASSERT_FALSE(unknown);
  EXPECT_NE(unknown.error().message.find("word 2"), std::string::npos) << unknown.error().message;
  // Two words swapped: every word is real, the checksum catches it.
  auto swapped = DecodeRecoveryPhrase(
      "winner legal thank year wave sausage worth useful legal winner thank year wave "
      "sausage worth useful legal winner thank year wave sausage worth title");
  ASSERT_FALSE(swapped);
  EXPECT_NE(swapped.error().message.find("does not check out"), std::string::npos);
  EXPECT_FALSE(EncodeRecoveryPhrase(ByteVector(16, 0))) << "only a 256-bit seed";
}

TEST(RecoverySeedTest, TheSameSeedDerivesTheSameAccountEveryTime) {
  const ByteVector seed = Filled(0x42);
  const RecoveryKeys a = DeriveRecoveryKeys(seed).value();
  const RecoveryKeys b = DeriveRecoveryKeys(seed).value();
  EXPECT_EQ(a.account_ml_dsa_seed, b.account_ml_dsa_seed);
  EXPECT_EQ(a.locker_key, b.locker_key);
  const auto first = MlDsa::GenerateKeyPairFromSeed(a.account_ml_dsa_seed).value();
  const auto again = MlDsa::GenerateKeyPairFromSeed(b.account_ml_dsa_seed).value();
  EXPECT_EQ(AccountIdFromMlDsaPublicKey(first.public_key).value(),
            AccountIdFromMlDsaPublicKey(again.public_key).value());
  EXPECT_EQ(HybridKem::GenerateKeyPairFromSeed(a.account_ml_kem_coins)->public_key,
            HybridKem::GenerateKeyPairFromSeed(b.account_ml_kem_coins)->public_key);

  // Every label derives something else, and another seed derives another account.
  // Compared as hex: a set of byte vectors trips GCC 13's -Wstringop-overread in Release (a false positive).
  const std::set<std::string> parts{
      BytesToHex(a.account_ml_dsa_seed),
      BytesToHex(ByteVector(a.account_ml_kem_coins.begin(), a.account_ml_kem_coins.begin() + 32)),
      BytesToHex(a.locker_key), BytesToHex(a.locker_signing_seed)};
  const std::set<std::string> parts_with_operator{
      BytesToHex(a.account_ml_dsa_seed),
      BytesToHex(ByteVector(a.account_ml_kem_coins.begin(), a.account_ml_kem_coins.begin() + 32)),
      BytesToHex(a.locker_key), BytesToHex(a.locker_signing_seed), BytesToHex(RetiredRelayOperatorSeed(Filled(0x42)))};
  EXPECT_EQ(parts.size(), 4u);
  EXPECT_EQ(parts_with_operator.size(), 5u);
  EXPECT_NE(DeriveRecoveryKeys(Filled(0x43))->account_ml_dsa_seed, a.account_ml_dsa_seed);
  EXPECT_FALSE(DeriveRecoveryKeys(ByteVector(31, 0)));
}

// The retired one-key-for-all-nodes label as first written (v7.3.0): its output is frozen in the vectors, and the
// derivation here still gives it. Each node has its own key now (DeriveRelayOperatorSeed).
TEST(RecoverySeedTest, TheRetiredRelayOperatorSeedIsFrozen) {
  EXPECT_EQ(BytesToHex(RetiredRelayOperatorSeed(Filled(0x42))),
            "6d44f69e2349a00e41263ce16f67e087151cef559217c8dece3368c8cd0db538");
}

// Each node's operator key (pp-specs CLAIM.md, ON009): the label `relay-operator:` and the PeerId as the claim code
// carries it. An app that restores an account derives the same key for each of its nodes.
TEST(RecoverySeedTest, EachNodesOperatorSeedIsFrozen) {
  EXPECT_EQ(BytesToHex(DeriveRelayOperatorSeed(Filled(0x42), kNodeA).value()),
            "ca565408cc68c01b1872ac4aa6dac0d733bab2c403c6a4e68e55df9592a9afe5");
}

TEST(RecoverySeedTest, EachNodeHasItsOwnOperatorSeed) {
  const ByteVector a = DeriveRelayOperatorSeed(Filled(0x42), kNodeA).value();
  EXPECT_EQ(a.size(), 32u);
  EXPECT_EQ(DeriveRelayOperatorSeed(Filled(0x42), kNodeA).value(), a);
  EXPECT_NE(DeriveRelayOperatorSeed(Filled(0x42), kNodeB).value(), a);
  EXPECT_NE(DeriveRelayOperatorSeed(Filled(0x43), kNodeA).value(), a);
  EXPECT_NE(RetiredRelayOperatorSeed(Filled(0x42)), a);
  EXPECT_TRUE(MlDsa::GenerateKeyPairFromSeed(a));
}

TEST(RecoverySeedTest, AnOperatorSeedNeedsASeedAndAPeerId) {
  EXPECT_FALSE(DeriveRelayOperatorSeed(ByteVector(31, 0x42), kNodeA));
  EXPECT_FALSE(DeriveRelayOperatorSeed(Filled(0x42), ""));
  EXPECT_FALSE(DeriveRelayOperatorSeed(Filled(0x42), "QmTWkSQAcGsETogTFKrPJ3GzdHG3vP9UwXVyp2HeK9YBv"));
  EXPECT_FALSE(DeriveRelayOperatorSeed(Filled(0x42), std::string(" ") + kNodeA));
}

TEST(RecoverySeedVectorsTest, WriteAFreshFileWhenAsked) {
  if (!kFile.WriteRequested()) {
    GTEST_SKIP() << kFile.SkipReason();
  }
  ASSERT_TRUE(kFile.Write(BuildVectors()));
}

// Until pp-specs at the pinned tag has the file, the committed-file check skips.
TEST(RecoverySeedVectorsTest, TheCommittedFileIsWhatTheDerivationsMake) {
  if (!std::filesystem::exists(kFile.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kFile.committed_path();
  }
  EXPECT_EQ(kFile.ReadText(), test::VectorFile::Text(BuildVectors())) << kFile.RegenerateHint();
}

} // namespace
} // namespace pp::core
