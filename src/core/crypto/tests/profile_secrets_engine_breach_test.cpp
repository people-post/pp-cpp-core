// A consumer that calls the engine back from inside its SetDek or ClearDek breaks the thread rule: the engine's lock is
// held there, so the call would hang the unlock. Each entry point fails at once instead, in every build: an error that
// names the rule, or (a call that returns nothing) a logged abort. The calls a consumer may make still answer.
#include "core/crypto/ProfileSecretsEngine.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace pp::core {
namespace {

constexpr char kBreach[] = "called from inside a DEK consumer's SetDek or ClearDek";

/** Runs `on_set` from inside SetDek, `on_clear` from inside ClearDek. */
class ReentrantConsumer final : public IDekConsumer {
public:
  std::function<void()> on_set;
  std::function<void()> on_clear;

  Roe<void> SetDek(ByteVector) override {
    if (on_set) {
      auto run = std::move(on_set); // once
      on_set = nullptr;
      run();
    }
    return {};
  }
  void ClearDek() override {
    if (on_clear) {
      auto run = std::move(on_clear);
      on_clear = nullptr;
      run();
    }
  }
};

class ProfileSecretsEngineBreachTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_secrets_breach_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    ASSERT_TRUE(static_cast<bool>(engine_.Initialize(dir_.string())));
    engine_.RegisterDekConsumer(&consumer_);
  }
  void TearDown() override {
    engine_.UnregisterDekConsumer(&consumer_);
    engine_.Shutdown();
    std::filesystem::remove_all(dir_);
  }

  /** Unlocks with `call` made from inside the fan-out; returns what the call answered. */
  Error ErrorFromInside(const std::function<Error()>& call) {
    Error answered;
    consumer_.on_set = [&]() { answered = call(); };
    EXPECT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
    return answered;
  }

  std::filesystem::path dir_;
  ReentrantConsumer consumer_;
  ProfileSecretsEngine engine_;
};

template <typename T> Error ErrorOf(const Roe<T>& result) {
  return result ? Error("answered") : result.error();
}

TEST_F(ProfileSecretsEngineBreachTest, EveryCallThatReturnsAnErrorNamesTheRule) {
  const std::vector<std::pair<std::string, std::function<Error()>>> calls = {
      {"Initialize", [this]() { return ErrorOf(engine_.Initialize(dir_.string())); }},
      {"Unlock", [this]() { return ErrorOf(engine_.Unlock(SecretText("1234"))); }},
      {"RedistributeUnlockedDek", [this]() { return ErrorOf(engine_.RedistributeUnlockedDek()); }},
      {"UnlockedDek", [this]() { return ErrorOf(engine_.UnlockedDek()); }},
      {"TryGraceUnlock", [this]() { return ErrorOf(engine_.TryGraceUnlock()); }},
      {"RememberGrace", [this]() { return ErrorOf(engine_.RememberGrace(15)); }},
      {"TouchGrace", [this]() { return ErrorOf(engine_.TouchGrace(15)); }},
      {"ApplyGraceWindow", [this]() { return ErrorOf(engine_.ApplyGraceWindow(15)); }},
      {"TryBiometricUnlock", [this]() { return ErrorOf(engine_.TryBiometricUnlock("Unlock")); }},
      {"EnableBiometric", [this]() { return ErrorOf(engine_.EnableBiometric("1234")); }},
      {"VerifyPin", [this]() { return ErrorOf(engine_.VerifyPin("1234")); }},
      {"ChangePin", [this]() { return ErrorOf(engine_.ChangePin("1234", "5678")); }},
  };
  for (const auto& [name, call] : calls) {
    const Error error = ErrorFromInside(call);
    EXPECT_NE(error.message.find("ProfileSecretsEngine::" + name + " " + kBreach), std::string::npos)
        << name << ": " << error.message;
    engine_.Lock();
  }
  EXPECT_TRUE(static_cast<bool>(engine_.VerifyPin("1234"))) << "the PIN did not change from inside";
}

TEST_F(ProfileSecretsEngineBreachTest, ACallBackFromClearDekNamesTheRuleToo) {
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  Error answered;
  consumer_.on_clear = [&]() { answered = ErrorOf(engine_.Unlock(SecretText("1234"))); };
  engine_.Lock();
  EXPECT_NE(answered.message.find(std::string("ProfileSecretsEngine::Unlock ") + kBreach), std::string::npos)
      << answered.message;
  EXPECT_FALSE(engine_.IsUnlocked());
}

TEST_F(ProfileSecretsEngineBreachTest, TheCallsAConsumerMayMakeStillAnswer) {
  bool unlocked_seen = true;
  bool initialized_seen = false;
  std::string data_dir;
  std::string profile_id;
  consumer_.on_set = [&]() {
    unlocked_seen = engine_.IsUnlocked();
    initialized_seen = engine_.IsInitialized();
    data_dir = engine_.ProfileDataDir();
    profile_id = engine_.ProfileId();
  };
  ASSERT_TRUE(static_cast<bool>(engine_.Unlock(SecretText("1234"))));
  EXPECT_FALSE(unlocked_seen) << "the fan-out runs before the engine counts as unlocked";
  EXPECT_TRUE(initialized_seen);
  EXPECT_EQ(data_dir, dir_.string());
  EXPECT_EQ(profile_id, engine_.ProfileId());
}

// The calls that return nothing (or a plain value) cannot answer an error: they abort with the rule in the log.
using ProfileSecretsEngineBreachDeathTest = ProfileSecretsEngineBreachTest;

TEST_F(ProfileSecretsEngineBreachDeathTest, EveryCallThatReturnsNothingAbortsNamingTheRule) {
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  const std::vector<std::pair<std::string, std::function<void()>>> calls = {
      {"Shutdown", [this]() { engine_.Shutdown(); }},
      {"HasVault", [this]() { (void)engine_.HasVault(); }},
      {"NeedsUnlock", [this]() { (void)engine_.NeedsUnlock(); }},
      {"SetOnUnlocked", [this]() { engine_.SetOnUnlocked(nullptr); }},
      {"RegisterDekConsumer", [this]() { engine_.RegisterDekConsumer(&consumer_); }},
      {"UnregisterDekConsumer", [this]() { engine_.UnregisterDekConsumer(&consumer_); }},
      {"AttachGrace", [this]() { engine_.AttachGrace(nullptr, nullptr); }},
      {"GraceSupported", [this]() { (void)engine_.GraceSupported(); }},
      {"ForgetGrace", [this]() { engine_.ForgetGrace(); }},
      {"AttachBiometric", [this]() { engine_.AttachBiometric(nullptr); }},
      {"BiometricSupported", [this]() { (void)engine_.BiometricSupported(); }},
      {"BiometricEnabled", [this]() { (void)engine_.BiometricEnabled(); }},
      {"DisableBiometric", [this]() { engine_.DisableBiometric(); }},
      {"Lock", [this]() { engine_.Lock(); }},
      {"Vault", [this]() { (void)engine_.Vault(); }},
      {"Vault", [this]() { (void)static_cast<const ProfileSecretsEngine&>(engine_).Vault(); }},
  };
  for (const auto& [name, call] : calls) {
    EXPECT_DEATH(
        {
          consumer_.on_set = call;
          (void)engine_.Unlock(SecretText("1234"));
        },
        "ProfileSecretsEngine::" + name + " called from inside a DEK consumer")
        << name;
  }
}

} // namespace
} // namespace pp::core
