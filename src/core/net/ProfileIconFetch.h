#pragma once

#include "core/people/ContactTypes.h"
#include "core/people/ProfileIconCache.h"

#include "common/Error.h"

#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

Roe<void> FetchProfileIcon(const std::string& profile_dir, const std::string& cache_key,
                           const mesh::ProfileIconRef& icon);

Roe<void> FetchProfileIconIfNeeded(const std::string& profile_dir, const std::string& cache_key,
                                   const mesh::ProfileIconRef& icon);

} // namespace pp::core
