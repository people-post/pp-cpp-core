#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"
#include "core/types/CommonNames.h"

namespace pp::core {

inline constexpr size_t kAttachmentContentHashSize = 32;

/** BLAKE2b-256 of attachment plaintext (D075 / R016). */
Roe<ByteVector> AttachmentContentHash(const ByteVector& plaintext);

} // namespace pp::core
