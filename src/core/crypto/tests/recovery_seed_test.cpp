// The recovery seed and its phrase: BIP-0039 words for the seed itself, and what it derives. What it derives is
// frozen: pp-specs vectors/recovery_seed_vectors.json (PP_WRITE_RECOVERY_SEED_VECTORS=<path> writes a fresh one).
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/HybridKem.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/RecoveryPhrase.h"
#include "core/crypto/RecoverySeed.h"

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

/** One seed's case: the seed, its phrase, each label's output and the account it makes. */
pp::common::Object SeedCase(const std::string& name, const ByteVector& seed) {
  const RecoveryKeys keys = DeriveRecoveryKeys(seed).value();
  const auto account = MlDsa::GenerateKeyPairFromSeed(keys.account_ml_dsa_seed).value();
  pp::common::Object derived;
  derived.set("account-ml-dsa", BytesToHex(keys.account_ml_dsa_seed));
  derived.set("account-ml-kem", BytesToHex(keys.account_ml_kem_coins));
  derived.set("locker-key", BytesToHex(keys.locker_key));
  derived.set("locker-signing", BytesToHex(keys.locker_signing_seed));
  derived.set("relay-operator", BytesToHex(keys.relay_operator_seed));
  pp::common::Object row;
  row.set("name", name);
  row.set("seed_hex", BytesToHex(seed));
  row.set("phrase", EncodeRecoveryPhrase(seed)->Reveal());
  row.set("derived_hex", pp::common::ObjectValue(std::move(derived)));
  row.set("account_id", AccountIdFromMlDsaPublicKey(account.public_key).value());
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
           "account-ml-dsa seed makes. Written by pp-cpp-core's recovery_seed_test.");
  file.set("version", int64_t{1});
  file.set("salt", "pp-browser-recovery-v1");
  std::vector<pp::common::Value> cases = {pp::common::ObjectValue(SeedCase("zeros", Filled(0x00))),
                                          pp::common::ObjectValue(SeedCase("0x42 repeated", Filled(0x42))),
                                          pp::common::ObjectValue(SeedCase("00 01 … 1f", counting))};
  file.set("cases", pp::common::ArrayValue(std::move(cases)));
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
      BytesToHex(a.locker_key), BytesToHex(a.locker_signing_seed), BytesToHex(a.relay_operator_seed)};
  EXPECT_EQ(parts.size(), 4u);
  EXPECT_EQ(parts_with_operator.size(), 5u);
  EXPECT_EQ(a.relay_operator_seed.size(), 32u);
  EXPECT_NE(DeriveRecoveryKeys(Filled(0x43))->account_ml_dsa_seed, a.account_ml_dsa_seed);
  EXPECT_FALSE(DeriveRecoveryKeys(ByteVector(31, 0)));
}

// The relay operator's label (pp-specs CLAIM.md: the operator key comes back with the account) as first written: an app
// that restores an account must find the same operator set, so its nodes' certificates stay its own.
TEST(RecoverySeedTest, TheRelayOperatorSeedIsFrozen) {
  EXPECT_EQ(BytesToHex(DeriveRecoveryKeys(Filled(0x42))->relay_operator_seed),
            "6d44f69e2349a00e41263ce16f67e087151cef559217c8dece3368c8cd0db538");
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
