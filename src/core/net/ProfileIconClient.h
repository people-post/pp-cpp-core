#pragma once

#include "core/net/BlobClient.h"
#include "core/people/IdentityStore.h"

#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

struct PreparedProfileIcon {
  std::vector<uint8_t> bytes;
  std::string content_type;
  std::string kind;
  std::string file_extension;
};

Roe<BlobPresignResult> UploadPreparedProfileIcon(IBlobClient& blob, IdentityStore& identity,
                                                 const std::string& profile_dir, const PreparedProfileIcon& prepared);

Roe<void> ClearHostedProfileIcon(IBlobClient& blob, IdentityStore& identity, const std::string& profile_dir);

} // namespace pp::core
