#include "core/crypto/DataKeyVault.h"
#include "core/types/Localized.h"
#include "core/types/PlatformLimits.h"
#include "core/base/BoundedRead.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/EncryptedPayload.h"
#include "core/crypto/FileCipher.h"
#include "core/crypto/MessageCipher.h"
#include "common/AtomicFileWrite.h"
#include "core/error/AppError.h"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <sodium.h>
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

constexpr char kVaultMagic[4] = {'P', 'P', 'B', 'V'};
constexpr size_t kVaultHeaderSize = 4 + 1 + 8 + 8 + crypto_pwhash_SALTBYTES + kAeadNonceSize;

void AppendU64Le(ByteVector& out, const uint64_t value) {
  for (int i = 0; i < 8; ++i) {
    out.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xffu));
  }
}

Roe<uint64_t> ReadU64Le(const ByteVector& bytes, const size_t offset) {
  if (bytes.size() < offset + 8) {
    return Error("Vault file truncated");
  }
  uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(bytes[offset + static_cast<size_t>(i)]) << (8 * i);
  }
  return value;
}

Roe<void> CheckVaultHeader(const ByteVector& bytes) {
  if (bytes.size() < kVaultHeaderSize + crypto_aead_xchacha20poly1305_ietf_abytes()) {
    return Error("vault.bin too short");
  }
  if (std::memcmp(bytes.data(), kVaultMagic, 4) != 0) {
    return Error("Invalid vault.bin magic");
  }
  if (bytes[4] != kVaultFileVersion) {
    return Error("Unsupported vault.bin version");
  }
  return {};
}

/** `bytes` as a key, then the buffer wiped whatever its size: no path after this has a plain DEK to wipe. */
std::optional<pp::crypto::SecretArray<kDataEncryptionKeySize>> TakeKey(ByteVector& bytes) {
  auto key = pp::crypto::SecretArray<kDataEncryptionKeySize>::CopyOf(bytes);
  pp::crypto::WipeWhole(bytes);
  return key;
}

} // namespace

DataKeyVault::DataKeyVault(std::string vault_path, std::string profile_id)
    : vault_path_(std::move(vault_path)), profile_id_(std::move(profile_id)) {}

DataKeyVault::DataKeyVault(const DataKeyVault& other) : vault_path_(other.vault_path_), profile_id_(other.profile_id_) {
  if (other.dek_) {
    dek_.emplace(other.dek_->Copy());
  }
}

DataKeyVault::DataKeyVault(DataKeyVault&& other) noexcept
    : vault_path_(std::move(other.vault_path_)),
      profile_id_(std::move(other.profile_id_)),
      dek_(std::move(other.dek_)) {
  other.dek_.reset();
}

DataKeyVault::~DataKeyVault() {
  Lock();
}

DataKeyVault& DataKeyVault::operator=(const DataKeyVault& other) {
  if (this != &other) {
    Lock();
    vault_path_ = other.vault_path_;
    profile_id_ = other.profile_id_;
    if (other.dek_) {
      dek_.emplace(other.dek_->Copy());
    }
  }
  return *this;
}

DataKeyVault& DataKeyVault::operator=(DataKeyVault&& other) noexcept {
  if (this != &other) {
    Lock();
    vault_path_ = std::move(other.vault_path_);
    profile_id_ = std::move(other.profile_id_);
    dek_ = std::move(other.dek_);
    other.dek_.reset();
  }
  return *this;
}

std::string DataKeyVault::VaultPathForProfile(const std::string& profile_data_dir) {
  return (std::filesystem::path(profile_data_dir) / "vault.bin").string();
}

bool DataKeyVault::Exists(const std::string& vault_path) {
  std::error_code ec;
  return std::filesystem::exists(vault_path, ec) && !ec;
}

bool DataKeyVault::Exists() const {
  return Exists(vault_path_);
}

void DataKeyVault::Lock() {
  dek_.reset(); // the key wipes itself
}

Roe<ByteVector> DataKeyVault::Dek() const {
  if (!dek_) {
    return AppError::Pin(Err::Pin::Required, "Profile vault is locked");
  }
  const auto bytes = dek_->View();
  return ByteVector(bytes.begin(), bytes.end());
}

Roe<void> DataKeyVault::UnlockWithDek(ByteVector dek) {
  auto key = TakeKey(dek);
  if (!key) {
    return Error("Invalid DEK size");
  }
  dek_ = std::move(*key);
  return {};
}

Roe<ByteVector> DataKeyVault::WrapDek(const Key& kek, const Key& dek) const {
  const std::string aad = FileCipher::BuildAad("vault-dek", profile_id_);
  return FileCipher::Encrypt(kek.View(), dek.View(), aad);
}

Roe<ByteVector> DataKeyVault::ReadVaultFile() const {
  return ReadVaultFile(vault_path_);
}

Roe<ByteVector> DataKeyVault::ReadVaultFile(const std::string& vault_path) {
  std::ifstream in(vault_path, std::ios::binary);
  if (!in) {
    return Error("Failed to open vault.bin");
  }
  auto read = ReadBoundedBytes(in, kMaxProfileJsonFileBytes); // a vault is well under 1 KiB
  if (!read) {
    return Error("Failed to read vault.bin: " + read.error().message);
  }
  ByteVector bytes = std::move(*read);
  if (auto checked = CheckVaultHeader(bytes); !checked) {
    return checked.error();
  }
  return bytes;
}

Roe<ByteVector> DataKeyVault::BuildVaultBytes(const PinKdfParams& params, const ByteVector& wrapped_dek) {
  if (params.salt.size() != crypto_pwhash_SALTBYTES) {
    return Error("Invalid vault salt");
  }
  auto decoded = EncryptedPayload::DecodeBlob(wrapped_dek);
  if (!decoded) {
    return decoded.error();
  }
  ByteVector out;
  out.reserve(kVaultHeaderSize + decoded->ciphertext.size());
  out.insert(out.end(), kVaultMagic, kVaultMagic + 4);
  out.push_back(kVaultFileVersion);
  AppendU64Le(out, params.opslimit);
  AppendU64Le(out, params.memlimit);
  out.insert(out.end(), params.salt.begin(), params.salt.end());
  out.insert(out.end(), decoded->nonce.begin(), decoded->nonce.end());
  out.insert(out.end(), decoded->ciphertext.begin(), decoded->ciphertext.end());
  return out;
}

Roe<void> DataKeyVault::WriteVaultFile(const PinKdfParams& params, const ByteVector& wrapped_dek) const {
  auto bytes = BuildVaultBytes(params, wrapped_dek);
  if (!bytes) {
    return bytes.error();
  }
  return AtomicFileWrite::Write(vault_path_, *bytes);
}

Roe<ByteVector> DataKeyVault::SealDek(const ByteVector& dek, const std::string_view profile_id,
                                      const std::string_view pin) {
  if (dek.size() != kDataEncryptionKeySize) {
    return Error("Invalid DEK size");
  }
  auto params = PinKeyDeriver::GenerateParams();
  if (!params) {
    return params.error();
  }
  auto kek = PinKeyDeriver::DeriveKek(pin, *params);
  if (!kek) {
    return kek.error();
  }
  auto wrapped = FileCipher::Encrypt(kek->View(), dek, FileCipher::BuildAad("vault-dek", profile_id));
  if (!wrapped) {
    return wrapped.error();
  }
  return BuildVaultBytes(*params, *wrapped);
}

Roe<void> DataKeyVault::WriteSealed(const ByteVector& vault_bytes) const {
  if (auto checked = CheckVaultHeader(vault_bytes); !checked) {
    return checked.error();
  }
  return AtomicFileWrite::Write(vault_path_, vault_bytes);
}

Roe<void> DataKeyVault::WrapAndStore(std::string_view pin, Key dek) {
  auto params = PinKeyDeriver::GenerateParams();
  if (!params) {
    return params.error();
  }
  auto kek = PinKeyDeriver::DeriveKek(pin, *params);
  if (!kek) {
    return kek.error();
  }
  auto wrapped = WrapDek(*kek, dek);
  if (!wrapped) {
    return wrapped.error();
  }
  if (auto written = WriteVaultFile(*params, *wrapped); !written) {
    return written.error();
  }
  dek_ = std::move(dek);
  return {};
}

Roe<void> DataKeyVault::Create(std::string_view pin) {
  if (Exists()) {
    return Error("vault.bin already exists");
  }
  return WrapAndStore(pin, Key::Random());
}

Roe<void> DataKeyVault::CreateWithDek(std::string_view pin, ByteVector dek) {
  auto key = TakeKey(dek);
  if (Exists()) {
    return Error("vault.bin already exists");
  }
  if (!key) {
    return Error("Invalid DEK size");
  }
  return WrapAndStore(pin, std::move(*key));
}

Roe<void> DataKeyVault::ReplaceWithDek(std::string_view pin, ByteVector dek) {
  auto key = TakeKey(dek);
  if (!key) {
    return Error("Invalid DEK size");
  }
  if (Exists()) {
    if (auto unlocked = Unlock(pin); !unlocked) {
      return unlocked.error();
    }
  }
  return WrapAndStore(pin, std::move(*key));
}

Roe<void> DataKeyVault::Unlock(std::string_view pin) {
  auto bytes = ReadVaultFile();
  if (!bytes) {
    return bytes.error();
  }
  auto dek = UnwrapKey(*bytes, profile_id_, pin);
  if (!dek) {
    return dek.error();
  }
  dek_ = std::move(*dek);
  return {};
}

Roe<ByteVector> DataKeyVault::UnwrapDekFromVaultBytes(const ByteVector& vault_bytes, std::string_view profile_id,
                                                      std::string_view pin) {
  auto dek = UnwrapKey(vault_bytes, profile_id, pin);
  if (!dek) {
    return dek.error();
  }
  const auto bytes = dek->View();
  return ByteVector(bytes.begin(), bytes.end());
}

Roe<DataKeyVault::Key> DataKeyVault::UnwrapKey(const ByteVector& vault_bytes, std::string_view profile_id,
                                               std::string_view pin) {
  if (auto checked = CheckVaultHeader(vault_bytes); !checked) {
    return checked.error();
  }
  auto opslimit = ReadU64Le(vault_bytes, 5);
  if (!opslimit) {
    return opslimit.error();
  }
  auto memlimit = ReadU64Le(vault_bytes, 13);
  if (!memlimit) {
    return memlimit.error();
  }
  PinKdfParams params;
  params.opslimit = *opslimit;
  params.memlimit = *memlimit;
  params.salt.assign(vault_bytes.begin() + 21, vault_bytes.begin() + 21 + crypto_pwhash_SALTBYTES);
  const size_t nonce_off = 21 + crypto_pwhash_SALTBYTES;
  EncryptedBlob wrapped_blob;
  wrapped_blob.nonce.assign(vault_bytes.begin() + nonce_off, vault_bytes.begin() + nonce_off + kAeadNonceSize);
  wrapped_blob.ciphertext.assign(vault_bytes.begin() + nonce_off + kAeadNonceSize, vault_bytes.end());
  auto wrapped = EncryptedPayload::EncodeBlob(wrapped_blob);
  if (!wrapped) {
    return wrapped.error();
  }
  auto kek = PinKeyDeriver::DeriveKek(pin, params);
  if (!kek) {
    return kek.error();
  }
  auto dek = FileCipher::Decrypt(kek->View(), std::move(*wrapped), FileCipher::BuildAad("vault-dek", profile_id));
  if (!dek) {
    return AppError::Pin(Err::Pin::Generic, "Incorrect PIN or corrupt vault").WithUser(Localized("pin.error.wrong"));
  }
  auto key = TakeKey(*dek);
  if (!key) {
    return Error("vault.bin holds a DEK of the wrong size");
  }
  return std::move(*key);
}

Roe<void> DataKeyVault::ChangePin(std::string_view old_pin, std::string_view new_pin) {
  // Verify the old PIN without touching dek_: a worker thread may be reading it, and the DEK itself
  // does not change — only its wrap does.
  auto bytes = ReadVaultFile();
  if (!bytes) {
    return bytes.error();
  }
  auto dek = UnwrapKey(*bytes, profile_id_, old_pin);
  if (!dek) {
    return dek.error();
  }
  auto params = PinKeyDeriver::GenerateParams();
  if (!params) {
    return params.error();
  }
  auto kek = PinKeyDeriver::DeriveKek(new_pin, *params);
  if (!kek) {
    return kek.error();
  }
  auto wrapped = WrapDek(*kek, *dek);
  if (!wrapped) {
    return wrapped.error();
  }
  if (auto written = WriteVaultFile(*params, *wrapped); !written) {
    return written.error();
  }
  if (!dek_) {
    dek_ = std::move(*dek);
  }
  return {};
}

} // namespace pp::core
