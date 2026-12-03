#include "core/crypto/AttachmentContentHash.h"

#include "core/crypto/CryptoUtil.h"

#include <sodium.h>
#include "core/types/CommonNames.h"

namespace pp::core {

Roe<ByteVector> AttachmentContentHash(const ByteVector& plaintext) {
  EnsureSodiumInit();
  ByteVector digest(kAttachmentContentHashSize);
  if (crypto_generichash(digest.data(), digest.size(), plaintext.data(), plaintext.size(), nullptr, 0) != 0) {
    return Error("Attachment content hash failed");
  }
  return digest;
}

} // namespace pp::core
