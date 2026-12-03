#pragma once

#include "common/Error.h"
#include "core/types/CommonNames.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pp::core {

using AccountSignBytes = std::vector<uint8_t>;

/** Unlocked account ML-DSA signing for durable local receipts (P002). */
class IAccountSigningAccess {
public:
  virtual ~IAccountSigningAccess() = default;

  virtual Roe<std::string> GetAccountId() const = 0;
  virtual Roe<std::string> SignAccountBytes(const AccountSignBytes& sign_bytes) const = 0;
};

} // namespace pp::core
