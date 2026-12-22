#pragma once

// A DEK consumer for the engine's tests: records each SetDek and ClearDek, and can refuse the next SetDek calls.
// RegisteredDekConsumer is one that stays registered with an engine for its lifetime (an early ASSERT return included).

#include "core/crypto/IDekConsumer.h"
#include "core/crypto/ProfileSecretsEngine.h"

#include "common/Error.h"

#include <string>
#include <utility>

namespace pp::core {

class RecordingDekConsumer final : public IDekConsumer {
public:
  int sets = 0;
  int clears = 0;
  int refuse_sets = 0; ///< This many SetDek calls fail (counted down)
  std::string name;    ///< DekConsumerName
  ByteVector dek;

  Roe<void> SetDek(ByteVector key) override {
    ++sets;
    if (refuse_sets > 0) {
      --refuse_sets;
      return Error("consumer refused the DEK");
    }
    dek = std::move(key);
    return {};
  }
  void ClearDek() override {
    ++clears;
    dek.clear();
  }
  std::string DekConsumerName() const override { return name; }
  bool HasDek() const { return !dek.empty(); }
};

class RegisteredDekConsumer final {
public:
  explicit RegisteredDekConsumer(ProfileSecretsEngine& engine) : engine_(engine) {
    engine_.RegisterDekConsumer(&consumer);
  }
  ~RegisteredDekConsumer() { engine_.UnregisterDekConsumer(&consumer); }
  RegisteredDekConsumer(const RegisteredDekConsumer&) = delete;
  RegisteredDekConsumer& operator=(const RegisteredDekConsumer&) = delete;

  RecordingDekConsumer consumer;

private:
  ProfileSecretsEngine& engine_;
};

} // namespace pp::core
