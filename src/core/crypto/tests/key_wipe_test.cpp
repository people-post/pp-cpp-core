// A vault (or an engine) dropped while unlocked must leave no key in freed memory. Reading memory after it is freed is
// undefined, so this binary's operator delete looks at each block just before it goes: while a test watches, a block
// that still holds the test's key pattern is counted. The first test shows the check sees an unwiped key.
//
// Linux only (malloc_usable_size), and not under a sanitizer, which brings its own allocator; elsewhere it skips. In CI
// the Linux leg of the `build` job (.github/workflows/build.yml) is the one that runs it: keep that leg free of
// sanitizers, or this test stops checking without failing.
#include "core/crypto/CryptoConstants.h"
#include "core/crypto/DataKeyVault.h"
#include "core/crypto/ProfileSecretsEngine.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <gtest/gtest.h>
#include <string>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_MEMORY__)
#define PP_KEY_WIPE_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define PP_KEY_WIPE_SANITIZED 1
#endif
#endif

#if defined(__linux__) && !defined(PP_KEY_WIPE_SANITIZED)
#define PP_KEY_WIPE_WATCH 1
#include <cstdlib>
#include <malloc.h>
#include <new>
#endif

namespace pp::core {
namespace {

constexpr uint8_t kKeyByte = 0xA7;

// While watching: how many freed blocks still held kDataEncryptionKeySize bytes of kKeyByte in a row.
thread_local bool g_watching = false;
thread_local int g_unwiped = 0;

#ifdef PP_KEY_WIPE_WATCH
void InspectBeforeFree(const void* block, const size_t size) {
  if (!g_watching || block == nullptr) {
    return;
  }
  const auto* bytes = static_cast<const uint8_t*>(block);
  size_t run = 0;
  for (size_t i = 0; i < size; ++i) {
    run = bytes[i] == kKeyByte ? run + 1 : 0;
    if (run == kDataEncryptionKeySize) {
      ++g_unwiped;
      return;
    }
  }
}
#endif

/** Counts unwiped key blocks freed inside its scope. */
class WatchFrees {
public:
  WatchFrees() {
    g_unwiped = 0;
    g_watching = true;
  }
  ~WatchFrees() { g_watching = false; }
  WatchFrees(const WatchFrees&) = delete;
  WatchFrees& operator=(const WatchFrees&) = delete;
  int Unwiped() const { return g_unwiped; }
};

} // namespace
} // namespace pp::core

#ifdef PP_KEY_WIPE_WATCH
void* operator new(const std::size_t size) {
  if (void* block = std::malloc(size == 0 ? 1 : size)) {
    return block;
  }
  throw std::bad_alloc();
}
void operator delete(void* block) noexcept {
  pp::core::InspectBeforeFree(block, block ? malloc_usable_size(block) : 0);
  std::free(block);
}
void operator delete(void* block, const std::size_t size) noexcept {
  pp::core::InspectBeforeFree(block, size);
  std::free(block);
}
#endif

namespace pp::core {
namespace {

class KeyWipeTest : public ::testing::Test {
protected:
  void SetUp() override {
#ifdef PP_KEY_WIPE_WATCH
    dir_ =
        std::filesystem::temp_directory_path() / ("pp_key_wipe_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
#else
    GTEST_SKIP() << "needs Linux and no sanitizer allocator";
#endif
  }
  void TearDown() override {
    if (!dir_.empty()) {
      std::filesystem::remove_all(dir_);
    }
  }

  std::filesystem::path dir_;
};

TEST_F(KeyWipeTest, TheCheckSeesAKeyFreedUnwiped) {
  WatchFrees watch;
  {
    ByteVector plain(kDataEncryptionKeySize, kKeyByte);
  }
  EXPECT_EQ(watch.Unwiped(), 1);
}

TEST_F(KeyWipeTest, AVaultDroppedWhileUnlockedLeavesNoKey) {
  WatchFrees watch;
  {
    DataKeyVault vault((dir_ / "vault.bin").string(), "profile");
    ASSERT_TRUE(static_cast<bool>(vault.UnlockWithDek(ByteVector(kDataEncryptionKeySize, kKeyByte))));
    ASSERT_TRUE(vault.IsUnlocked());
  } // no Lock
  EXPECT_EQ(watch.Unwiped(), 0);
}

TEST_F(KeyWipeTest, AVaultAssignedOverLeavesNoKey) {
  WatchFrees watch;
  {
    DataKeyVault vault((dir_ / "a.bin").string(), "profile");
    ASSERT_TRUE(static_cast<bool>(vault.UnlockWithDek(ByteVector(kDataEncryptionKeySize, kKeyByte))));
    vault = DataKeyVault((dir_ / "b.bin").string(), "profile"); // the unlocked key is replaced, not freed as is
    EXPECT_FALSE(vault.IsUnlocked());
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

// A DEK handed in is wiped whatever the call does with it, refusals included.
TEST_F(KeyWipeTest, ARefusedDekLeavesNoKey) {
  const std::string path = (dir_ / "vault.bin").string();
  {
    DataKeyVault maker(path, "profile");
    ASSERT_TRUE(static_cast<bool>(maker.CreateWithDek("1234", ByteVector(kDataEncryptionKeySize, 0x11))));
  }
  WatchFrees watch;
  {
    DataKeyVault vault(path, "profile");
    EXPECT_FALSE(vault.CreateWithDek("1234", ByteVector(kDataEncryptionKeySize, kKeyByte))) << "the vault exists";
    EXPECT_FALSE(vault.ReplaceWithDek("9999", ByteVector(kDataEncryptionKeySize, kKeyByte))) << "wrong PIN";
    EXPECT_FALSE(vault.UnlockWithDek(ByteVector(kDataEncryptionKeySize + 1, kKeyByte))) << "wrong size";
    EXPECT_FALSE(vault.IsUnlocked());
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

// Unlocking decrypts the DEK into a buffer of its own: that buffer goes wiped, and so does the DEK a refused PIN
// change unwrapped before it failed.
TEST_F(KeyWipeTest, UnlockingAndAFailedPinChangeLeaveNoKey) {
  const std::string path = (dir_ / "vault.bin").string();
  {
    DataKeyVault maker(path, "profile");
    ASSERT_TRUE(static_cast<bool>(maker.CreateWithDek("1234", ByteVector(kDataEncryptionKeySize, kKeyByte))));
  }
  WatchFrees watch;
  {
    DataKeyVault vault(path, "profile");
    ASSERT_TRUE(static_cast<bool>(vault.Unlock("1234")));
    vault.Lock();
    EXPECT_FALSE(vault.ChangePin("1234", "")) << "the new PIN is refused after the old one unwrapped the DEK";
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

TEST_F(KeyWipeTest, AnEngineDroppedWhileUnlockedLeavesNoKey) {
  {
    // The vault file under a known DEK, made outside the watch.
    DataKeyVault maker(DataKeyVault::VaultPathForProfile(dir_.string()), dir_.filename().string());
    ASSERT_TRUE(static_cast<bool>(maker.CreateWithDek("1234", ByteVector(kDataEncryptionKeySize, kKeyByte))));
  }
  WatchFrees watch;
  {
    ProfileSecretsEngine engine;
    ASSERT_TRUE(static_cast<bool>(engine.Initialize(dir_.string())));
    ASSERT_TRUE(static_cast<bool>(engine.Unlock(SecretText("1234"))));
    ASSERT_TRUE(engine.IsUnlocked());
  } // no Shutdown
  EXPECT_EQ(watch.Unwiped(), 0);
}

} // namespace
} // namespace pp::core
