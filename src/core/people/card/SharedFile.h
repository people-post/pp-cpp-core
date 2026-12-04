#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"
#include "common/Value.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

/**
 * The files people hand each other across the apps (pp-specs contracts/sharing/FILES.md; programs/cards SC005–SC007):
 * `.ppcard` (who someone is, Card.h), `.ppop` (waiting for signatures), `.ppcert` (a finished certificate). Each is a
 * UTF-8 JSON object that starts with `format` and `version`; a reader dispatches on `format`. None ever holds a secret.
 * The formats stay their owners': this reads the envelope and the certificate file's wrapper, not what is inside.
 */
namespace pp::core {

inline constexpr char kCardFileExtension[] = ".ppcard";
inline constexpr char kOperationFileExtension[] = ".ppop";
inline constexpr char kCertificateFileExtension[] = ".ppcert";

inline constexpr char kCertificateFileFormat[] = "pp-certificate";
inline constexpr int64_t kCertificateFileVersion = 1;
/** A relay certificate, version 1 or 2 (pp-specs contracts/relay/CERTIFICATE_V2.md). */
inline constexpr char kCertificateKindRelay[] = "relay-certificate";
/** pp-ledger's packed `T_BEACON_CERT` record (pp-ledger BEACON_AUTHORITY § Certificates out of band). */
inline constexpr char kCertificateKindBeacon[] = "beacon-certificate";

/** What every shared file starts with, and the object it is. */
struct SharedFileEnvelope {
  std::string format;
  int64_t version = 0;
  Object json;
};

/**
 * `json` holds, at any depth, a key a secret format has (`seed_b64`, a private or secret key), or names a secret
 * format (`pp-ledger-key-backup`, `pp-relay-operator-key`).
 */
bool HoldsSecretField(const Object& json);

/**
 * Reads a shared file's envelope: a JSON object of at most `max_bytes`, its `format` (the relay operator files' `kind`
 * reads as it) and its integer `version`, and no secret (HoldsSecretField). Whether the reader knows the format and
 * version is the format's reader's to say.
 */
Roe<SharedFileEnvelope> ReadSharedFile(std::string_view text, size_t max_bytes);

/** A finished certificate (`.ppcert`): its kind and its bytes. `note` is for people and never read. */
struct CertificateFile {
  std::string kind;
  std::string note;
  ByteVector certificate;

  bool operator==(const CertificateFile&) const = default;
};

/** The file's JSON: `format`, `version`, `kind`, `note` (when there is one), `certificate_b64`. */
std::string CertificateFileJson(const CertificateFile& file);
/**
 * Reads a certificate file: `format` `pp-certificate` (another is refused naming it), `version` above 1 is
 * AppError::NewerFormat, a kind other than relay-certificate or beacon-certificate is refused as a certificate this
 * app does not know, and `certificate_b64` must be non-empty standard base64. The certificate is not verified here:
 * its reader verifies it against its root before showing it as valid.
 */
Roe<CertificateFile> ReadCertificateFile(std::string_view text);

} // namespace pp::core
