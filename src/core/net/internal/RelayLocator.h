#pragma once

#include "core/net/RelayLink.h"

#include "common/Error.h"
#include "common/ValueJson.h"

#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core::relay_locator {

// What a node relay link and a node's claim code share (pp-specs LINK.md, CLAIM.md): a prefix and base64url JSON of at
// most 1536 bytes, found inside any text, with `relays` and `addrs` read and fitted alike.

/** The JSON object after the first `prefix` in `text`; `what` names the locator in the errors. */
Roe<Object> Find(const std::string& text, std::string_view prefix, std::string_view what);

/** The strings of `json[key]` when it is an array (others in it skipped); empty when there is none. */
std::vector<std::string> Strings(const Object& json, std::string_view key);

/**
 * `prefix` and the base64url of `json` (its leading fields) with `relays` (left out when none) and then `addrs`, each
 * address only while the JSON stays within 1536 bytes; the QR form takes the first 2 of each. Refused when the JSON is
 * over the bound without any address.
 */
Roe<std::string> Write(std::string_view prefix, Object json, const std::vector<std::string>& relays,
                       const std::vector<std::string>& addrs, RelayLinkForm form, std::string_view what);

} // namespace pp::core::relay_locator
