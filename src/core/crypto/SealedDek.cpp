#include "core/crypto/internal/SealedDek.h"

#include "common/AtomicFileWrite.h"
#include "core/base/BoundedRead.h"
#include "core/crypto/CryptoConstants.h"
#include "core/crypto/FileCipher.h"

#include <algorithm>
#include <fstream>
#include <system_error>
#include <utility>
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

constexpr uint8_t kEntryVersion = 1;
constexpr size_t kEntrySize = 1 + SealedDek::kKeySize;
constexpr size_t kMaxFileBytes = 4096; // version + nonce + 32-byte DEK + tag: well under this

} // namespace

Roe<void> SealedDek::SealFile(const std::filesystem::path& file, const Key& key, std::string_view aad,
                              std::span<const uint8_t> dek) {
  // FileCipher's bytes are an EncryptedPayload envelope with `aad` as the AAD: the format this file has always had.
  auto bytes = FileCipher::Encrypt(key.View(), dek, aad);
  if (!bytes) {
    return bytes.error();
  }
  return AtomicFileWrite::Write(file.string(), *bytes);
}

std::optional<ByteVector> SealedDek::OpenFile(const std::filesystem::path& file, const Key& key, std::string_view aad) {
  std::ifstream in(file, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  auto bytes = ReadBoundedBytes(in, kMaxFileBytes);
  in.close();
  if (!bytes) {
    return std::nullopt;
  }
  auto dek = FileCipher::Decrypt(key.View(), std::move(*bytes), aad);
  if (!dek) {
    return std::nullopt;
  }
  if (dek->size() != kDataEncryptionKeySize) {
    pp::crypto::WipeWhole(*dek);
    return std::nullopt;
  }
  return std::move(*dek);
}

Roe<void> SealedDek::Seal(ISecureBlobStore& store, const std::string& entry_name, const std::filesystem::path& file,
                          std::string_view aad, const ByteVector& dek, const SecureBlobAccess access) {
  if (dek.size() != kDataEncryptionKeySize) {
    return Error("Invalid DEK size");
  }
  const Key key = Key::Random();
  if (auto sealed = SealFile(file, key, aad, dek); !sealed) {
    return sealed.error();
  }
  ByteVector entry(kEntrySize); // the store takes a vector: wiped as soon as it is written
  entry[0] = kEntryVersion;
  std::ranges::copy(key.View(), entry.begin() + 1);
  auto stored = store.Write(entry_name, entry, access);
  pp::crypto::WipeWhole(entry);
  if (!stored) {
    // The file alone (or with an older entry) opens nothing: leave neither piece behind.
    Forget(store, entry_name, file);
    return stored.error();
  }
  return {};
}

Roe<SealedDek::Result> SealedDek::Open(ISecureBlobStore& store, const std::string& entry_name,
                                       const std::filesystem::path& file, std::string_view aad,
                                       const std::string& prompt) {
  Result result;
  std::error_code ec;
  if (!std::filesystem::exists(file, ec)) {
    Forget(store, entry_name, file);
    return result;
  }
  auto looked = prompt.empty() ? store.Lookup(entry_name) : store.LookupWithPrompt(entry_name, prompt);
  if (!looked) {
    return looked.error();
  }
  switch (looked->status) {
    case SecureBlobLookup::Status::Found:
      break;
    case SecureBlobLookup::Status::Missing:
      Forget(store, entry_name, file);
      return result;
    case SecureBlobLookup::Status::Unavailable:
      result.status = Status::Unavailable;
      result.code = looked->code;
      return result;
    case SecureBlobLookup::Status::Canceled:
      result.status = Status::Canceled;
      result.code = looked->code;
      return result;
  }
  const bool well_formed = looked->bytes.size() == kEntrySize && looked->bytes[0] == kEntryVersion;
  auto key = well_formed ? Key::CopyOf(std::span<const uint8_t>(looked->bytes).subspan(1)) : std::nullopt;
  pp::crypto::WipeWhole(looked->bytes);
  if (!key) {
    Forget(store, entry_name, file);
    return result;
  }
  auto dek = OpenFile(file, *key, aad);
  if (!dek) {
    Forget(store, entry_name, file);
    return result;
  }
  result.status = Status::Found;
  result.dek = std::move(*dek);
  return result;
}

void SealedDek::Forget(ISecureBlobStore& store, const std::string& entry_name, const std::filesystem::path& file) {
  (void)store.Delete(entry_name);
  std::error_code ec;
  std::filesystem::remove(file, ec);
}

} // namespace pp::core
