#include "core/base/Secret.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <new>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace pp::core {
namespace {

// A secret never becomes text by accident: no streaming (a logger streams what it is given), no conversion to a
// string.
template <class T>
concept Streams = requires(std::ostream& out, const T& value) { out << value; };
static_assert(!Streams<SecretText>);
static_assert(!std::is_convertible_v<SecretText, std::string>);
static_assert(!std::is_convertible_v<SecretText, std::string_view>);
static_assert(!std::is_convertible_v<SecretText, const char*>);
// The other way is free: text becomes a secret where it enters.
static_assert(std::is_convertible_v<std::string, SecretText>);

TEST(SecretTextTest, RevealIsTheOnlyWayToTheText) {
  const SecretText pin("4321");
  EXPECT_EQ(pin.Reveal(), "4321");
  EXPECT_EQ(pin.size(), 4u);
  EXPECT_FALSE(pin.empty());
}

TEST(SecretTextTest, ComparesByContent) {
  EXPECT_TRUE(SecretText("4321") == SecretText("4321"));
  EXPECT_FALSE(SecretText("4321") == SecretText("4322"));
  EXPECT_FALSE(SecretText("4321") == SecretText("43210"));
}

TEST(SecretTextTest, AMovedOrClearedSecretHoldsNothing) {
  SecretText from("the whole account");
  SecretText to(std::move(from));
  EXPECT_EQ(to.Reveal(), "the whole account");
  EXPECT_TRUE(from.empty()); // NOLINT(bugprone-use-after-move): wiped on purpose
  to.clear();
  EXPECT_TRUE(to.empty());
  SecretText replaced("old");
  replaced = SecretText("new");
  EXPECT_EQ(replaced.Reveal(), "new");
}

bool Holds(std::span<const unsigned char> bytes, std::string_view text) {
  return std::search(bytes.begin(), bytes.end(), text.begin(), text.end()) != bytes.end();
}

// A short secret (a PIN) lives inside the object, in the string's small buffer. A move leaves that buffer's bytes past
// the new size of zero, so a wipe over the text alone leaves the secret there.
TEST(SecretTextTest, AShortSecretLeavesNoByteInAValueItWasMovedFrom) {
  constexpr std::string_view kPin = "739518";
  const std::string_view tail = kPin.substr(1); // a move may clear the first byte, not the rest
  alignas(SecretText) unsigned char moved[sizeof(SecretText)];
  auto* from = new (moved) SecretText(kPin);
  const SecretText to(std::move(*from));
  from->~SecretText();
  EXPECT_FALSE(Holds(moved, tail)) << "move construction";

  alignas(SecretText) unsigned char assigned[sizeof(SecretText)];
  from = new (assigned) SecretText(kPin);
  SecretText target("x");
  target = std::move(*from);
  from->~SecretText();
  EXPECT_FALSE(Holds(assigned, tail)) << "move assignment";

  alignas(std::string) unsigned char given[sizeof(std::string)];
  auto* text = new (given) std::string(kPin);
  const SecretText taken(std::move(*text));
  text->~basic_string();
  EXPECT_FALSE(Holds(given, tail)) << "a std::string moved in";

  EXPECT_EQ(to.Reveal(), kPin);
  EXPECT_EQ(target.Reveal(), kPin);
  EXPECT_EQ(taken.Reveal(), kPin);
}

} // namespace
} // namespace pp::core
