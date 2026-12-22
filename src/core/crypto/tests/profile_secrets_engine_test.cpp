#include "core/crypto/ProfileSecretsEngine.h"

#include "core/crypto/tests/RecordingDekConsumer.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <thread>
#include <vector>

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

// Leaving clears the consumer's key (it holds one only while registered); after that it is never called again.
TEST_F(ProfileSecretsEngineConsumersTest, AnUnregisteredConsumerLosesItsKeyAndIsNotCalledAgain) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  engine_.UnregisterDekConsumer(&a);
  EXPECT_EQ(a.clears, 1);
  EXPECT_FALSE(a.HasDek());
  engine_.UnregisterDekConsumer(&a); // not registered: nothing
  engine_.Lock();
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_EQ(a.sets, 1);
  EXPECT_EQ(a.clears, 1);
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

TEST_F(ProfileSecretsEngineConsumersTest, ARefusedRedistributionLocksAgain) {
  RegisteredDekConsumer a_reg(engine_);
  RecordingDekConsumer& a = a_reg.consumer;
  RegisteredDekConsumer b_reg(engine_);
  RecordingDekConsumer& b = b_reg.consumer;
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  b.refuse_sets = 1;
  EXPECT_FALSE(static_cast<bool>(engine_.RedistributeUnlockedDek()));
  EXPECT_FALSE(engine_.IsUnlocked());
  EXPECT_FALSE(a.HasDek()) << "no consumer keeps a key the others lack";
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_TRUE(a.HasDek());
  EXPECT_TRUE(b.HasDek());
}

TEST_F(ProfileSecretsEngineConsumersTest, ARefusalNamesTheStore) {
  RegisteredDekConsumer refusing(engine_);
  refusing.consumer.name = "the message store";
  refusing.consumer.refuse_sets = 1;
  auto unlocked = engine_.Unlock(SecretText("1234"));
  ASSERT_FALSE(static_cast<bool>(unlocked));
  EXPECT_NE(unlocked.error().message.find("the message store"), std::string::npos) << unlocked.error().message;
  EXPECT_NE(unlocked.error().message.find("consumer refused the DEK"), std::string::npos);
  EXPECT_FALSE(engine_.IsUnlocked());
}

// A consumer that checks the fan-out rules as it is called: never after its unregistration returned, never beside
// another consumer call (so never two fan-outs at once).
class CheckingConsumer final : public IDekConsumer {
public:
  CheckingConsumer(std::atomic<int>& in_flight, std::atomic<int>& violations)
      : in_flight_(in_flight), violations_(violations) {}

  Roe<void> SetDek(ByteVector) override {
    Enter();
    ++sets;
    Leave();
    return {};
  }
  void ClearDek() override {
    Enter();
    ++clears;
    Leave();
  }

  std::atomic<bool> retired{false}; ///< Set once UnregisterDekConsumer returned
  std::atomic<int> sets{0};
  std::atomic<int> clears{0};

private:
  void Enter() {
    if (in_flight_.fetch_add(1) != 0) {
      ++violations_;
    }
    if (retired.load()) {
      ++violations_;
    }
    std::this_thread::yield();
  }
  void Leave() { in_flight_.fetch_sub(1); }

  std::atomic<int>& in_flight_;
  std::atomic<int>& violations_;
};

// Every state call from several threads at once: owners registering and unregistering their consumers, Lock, PIN
// unlocks, redistributions and reads. Under ThreadSanitizer this is also the data-race check.
TEST_F(ProfileSecretsEngineConsumersTest, CallsFromManyThreadsKeepTheFanOutRules) {
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  std::atomic<int> in_flight{0};
  std::atomic<int> violations{0};
  CheckingConsumer resident(in_flight, violations);
  engine_.RegisterDekConsumer(&resident);
  std::atomic<bool> stop{false};
  std::atomic<bool> first_lock{false};
  std::atomic<bool> locking_done{false};
  std::atomic<int> redistributed{0};

  // Owners come and go, and redistributions run, until the end. Phase 1: Lock runs while unlocks race it (each one
  // commits or answers "locked meanwhile"). Phase 2, ordered by the test and not by luck: a Lock, then an unlock
  // that must fan out to the resident while the owners and the redistributor still run, then redistributions.
  constexpr int kOwners = 3;
  std::vector<std::vector<std::unique_ptr<CheckingConsumer>>> retired(kOwners);
  std::vector<std::thread> owners;
  for (int o = 0; o < kOwners; ++o) {
    owners.emplace_back([&, o]() {
      while (!stop.load()) {
        auto consumer = std::make_unique<CheckingConsumer>(in_flight, violations);
        engine_.RegisterDekConsumer(consumer.get());
        std::this_thread::yield();
        engine_.UnregisterDekConsumer(consumer.get());
        consumer->retired = true;
        retired[o].push_back(std::move(consumer)); // kept alive: a late call is counted, not a crash
      }
    });
  }
  std::thread redistributor([&]() {
    while (!stop.load()) {
      if (engine_.RedistributeUnlockedDek()) { // refused while locked
        ++redistributed;
      }
      (void)engine_.IsUnlocked();
      (void)engine_.NeedsUnlock();
    }
  });
  std::thread locker([&]() {
    for (int i = 0; i < 200; ++i) {
      engine_.Lock();
      first_lock = true;
      std::this_thread::sleep_for(std::chrono::microseconds(500));
    }
    locking_done = true;
  });
  int racing_unlocks = 0;
  int other_errors = 0;
  std::thread unlocker([&]() {
    while (!first_lock.load()) {
      std::this_thread::yield();
    }
    while (!locking_done.load()) {
      auto unlocked = engine_.Unlock(SecretText("1234"));
      if (unlocked) {
        ++racing_unlocks;
      } else if (unlocked.error().message != "Profile locked during the unlock") {
        ++other_errors;
      }
    }
  });
  locker.join();
  unlocker.join();

  // Phase 2. The Lock clears the resident (it is registered); the unlock after it, with no Lock left to race it,
  // must hand the key to the resident; then a redistribution must reach it again.
  engine_.Lock();
  const int clears_after_lock = resident.clears.load();
  const int sets_before = resident.sets.load();
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  const int sets_after_unlock = resident.sets.load();
  // From here only the redistributor hands out the key (no unlock, no Lock): wait for it to reach the resident.
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (resident.sets.load() == sets_after_unlock && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::yield();
  }
  stop = true;
  for (auto& owner : owners) {
    owner.join();
  }
  redistributor.join();
  engine_.UnregisterDekConsumer(&resident);

  EXPECT_EQ(violations.load(), 0) << "a consumer was called after it unregistered, or beside another call";
  EXPECT_EQ(other_errors, 0) << "an unlock failed for another reason than a Lock landing during it";
  EXPECT_GT(clears_after_lock, 0) << "the Lock reached the registered resident";
  EXPECT_GT(sets_after_unlock, sets_before) << "the unlock after the Lock fanned out to the resident";
  EXPECT_GT(resident.sets.load(), sets_after_unlock) << "a redistribution beside the owners reached the resident";
  EXPECT_GT(redistributed.load(), 0);
  for (const auto& owner : retired) {
    EXPECT_FALSE(owner.empty());
  }
  (void)racing_unlocks; // phase 1 may commit any number: what counts there is how the others fail
}

} // namespace
} // namespace pp::core
