#include "core/crypto/ProfileSecretsEngine.h"

#include "core/crypto/tests/RecordingDekConsumer.h"

#include <cstdint>
#include <filesystem>
#include <gtest/gtest.h>
#include <string>

namespace pp::core {
namespace {

// The DEK fan-out: who gets the key on unlock, and who still does after Lock and after a failed unlock.
class ProfileSecretsEngineConsumersTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_secrets_engine_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    ASSERT_TRUE(static_cast<bool>(engine_.Initialize(dir_.string())));
  }
  void TearDown() override {
    engine_.Shutdown();
    std::filesystem::remove_all(dir_);
  }

  std::filesystem::path dir_;
  ProfileSecretsEngine engine_;
};

TEST_F(ProfileSecretsEngineConsumersTest, UnlockFansOutToEveryConsumer) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  RegisteredDekConsumer b_reg(engine_);
  RecordingDekConsumer& b = b_reg.consumer;
  engine_.RegisterDekConsumer(&a); // twice is once
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 1);
  EXPECT_EQ(b.sets, 1);
  EXPECT_TRUE(a.HasDek());
  EXPECT_EQ(a.dek, b.dek);
}

TEST_F(ProfileSecretsEngineConsumersTest, LockClearsTheKeysAndKeepsTheConsumers) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  engine_.Lock();
  EXPECT_EQ(a.clears, 1);
  EXPECT_FALSE(a.HasDek());
  EXPECT_FALSE(engine_.IsUnlocked());

  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 2) << "the next unlock reaches the consumer without registering again";
  EXPECT_TRUE(a.HasDek());
}

// Path 1 of 5 (the engine's Unlock): a SetDek that fails locks again; the next unlock still reaches every consumer.
TEST_F(ProfileSecretsEngineConsumersTest, AFailedUnlockKeepsTheConsumersForTheNextOne) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  RegisteredDekConsumer b_reg(engine_);
  RecordingDekConsumer& b = b_reg.consumer;
  b.refuse_sets = 1;
  EXPECT_FALSE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_FALSE(engine_.IsUnlocked());
  EXPECT_FALSE(a.HasDek()) << "the consumer that took the key had it cleared";

  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 2);
  EXPECT_EQ(b.sets, 2);
  EXPECT_TRUE(a.HasDek());
  EXPECT_TRUE(b.HasDek());
}

TEST_F(ProfileSecretsEngineConsumersTest, AnUnregisteredConsumerIsNotCalledAgain) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  engine_.UnregisterDekConsumer(&a);
  engine_.Lock();
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 1);
  EXPECT_EQ(a.clears, 0);
}

TEST_F(ProfileSecretsEngineConsumersTest, ShutdownClearsAndEmptiesTheList) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  engine_.Shutdown();
  EXPECT_EQ(a.clears, 1);
  EXPECT_FALSE(a.HasDek());

  ASSERT_TRUE(static_cast<bool>(engine_.Initialize(dir_.string())));
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 1) << "after Shutdown a consumer registers again";
}

TEST_F(ProfileSecretsEngineConsumersTest, RedistributeReachesTheSameConsumers) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  ASSERT_TRUE(static_cast<bool>(engine_.RedistributeUnlockedDek()));
  EXPECT_EQ(a.sets, 2);
  EXPECT_TRUE(a.HasDek());
}

} // namespace
} // namespace pp::core
