#pragma once

#include <string>
#include <string_view>

namespace pp::core {

/** Lowercase hex SHA-256 of `data` (empty input is valid). */
std::string Sha256Hex(std::string_view data);

} // namespace pp::core
