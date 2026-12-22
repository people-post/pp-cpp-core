#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Profile DEK consumer: an at-rest store that needs the profile's DEK implements SetDek/ClearDek and registers with
 * the profile's ProfileSecretsEngine, which fans unlock and lock out through this interface (on the engine's caller's
 * thread; see ProfileSecretsEngine's thread rule).
 */
class IDekConsumer {
public:
  virtual ~IDekConsumer() = default;

  /** Install a 32-byte DEK copy; replace any previous key (zeroed). */
  virtual Roe<void> SetDek(ByteVector dek) = 0;

  /** Zero and drop the in-memory DEK (vault lock / shutdown). */
  virtual void ClearDek() = 0;

  /** A short name for errors ("the message store"): an unlock that this consumer refuses names it. Empty: unnamed. */
  virtual std::string DekConsumerName() const { return {}; }
};

} // namespace pp::core
