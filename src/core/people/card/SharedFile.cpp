#include "core/people/card/SharedFile.h"

#include "core/crypto/CryptoUtil.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <array>
#include <string_view>

namespace pp::core {

namespace {

/** A certificate file is bounded as a card file is: several post-quantum signatures are kilobytes. */
constexpr size_t kMaxCertificateFileBytes = 128 * 1024;

/** Keys the secret formats hold: an operator key's seed, a private or secret key. */
constexpr std::array<std::string_view, 9> kSecretKeys = {"seed_b64",       "seed_hex",        "secret_key",
                                                         "secret_key_b64", "secretKey",       "privateKey",
                                                         "private_key",    "private_key_b64", "private_key_hex"};
/** The secret formats' names, as `format` or `kind`. */
constexpr std::array<std::string_view, 2> kSecretFormats = {"pp-ledger-key-backup", "pp-relay-operator-key"};

bool NamesSecretFormat(const Object& json) {
  for (const char* key : {"format", "kind"}) {
    if (const auto name = json.getString(key)) {
      for (const std::string_view secret : kSecretFormats) {
        if (*name == secret) {
          return true;
        }
      }
    }
  }
  return false;
}

bool HoldsSecretValue(const Value& value);

bool HoldsSecretObject(const Object& json) {
  if (NamesSecretFormat(json)) {
    return true;
  }
  for (const auto& [key, item] : json.entries()) {
    for (const std::string_view secret : kSecretKeys) {
      if (key == secret) {
        return true;
      }
    }
    if (HoldsSecretValue(item)) {
      return true;
    }
  }
  return false;
}

bool HoldsSecretValue(const Value& value) {
  if (const Object* object = asObject(value)) {
    return HoldsSecretObject(*object);
  }
  if (const Array* array = asArray(value)) {
    for (const Value& item : array->elements) {
      if (HoldsSecretValue(item)) {
        return true;
      }
    }
  }
  return false;
}

} // namespace

bool HoldsSecretField(const Object& json) {
  return HoldsSecretObject(json);
}

Roe<SharedFileEnvelope> ReadSharedFile(const std::string_view text, const size_t max_bytes) {
  if (text.size() > max_bytes) {
    return Error("the file is over " + std::to_string(max_bytes) + " bytes");
  }
  std::optional<Object> json = TryParseObject(std::string(text));
  if (!json) {
    return Error("the file is not a JSON object");
  }
  if (HoldsSecretField(*json)) {
    return Error("the file holds a secret: a shared file never does");
  }
  SharedFileEnvelope envelope;
  envelope.format = json->getString("format").value_or(json->getString("kind").value_or(""));
  if (envelope.format.empty()) {
    return Error("the file names no format");
  }
  const std::optional<int64_t> version = ObjectInt64(*json, "version");
  if (!version) {
    return Error(envelope.format + ": no version");
  }
  envelope.version = *version;
  envelope.json = std::move(*json);
  return envelope;
}

std::string CertificateFileJson(const CertificateFile& file) {
  Object json;
  json.set("format", kCertificateFileFormat);
  json.set("version", kCertificateFileVersion);
  json.set("kind", file.kind);
  if (!file.note.empty()) {
    json.set("note", file.note);
  }
  json.set("certificate_b64", Base64Encode(file.certificate));
  return DumpJson(json, 2) + "\n";
}

Roe<CertificateFile> ReadCertificateFile(const std::string_view text) {
  auto envelope = ReadSharedFile(text, kMaxCertificateFileBytes);
  if (!envelope) {
    return envelope.error();
  }
  if (envelope->format != kCertificateFileFormat) {
    return Error("not a certificate file: " + envelope->format);
  }
  if (envelope->version > kCertificateFileVersion) {
    return AppError::NewerFormat(std::string(kCertificateFileFormat) + " version " + std::to_string(envelope->version));
  }
  if (envelope->version < kCertificateFileVersion) {
    return Error(std::string(kCertificateFileFormat) + ": bad version " + std::to_string(envelope->version));
  }
  CertificateFile file;
  file.kind = envelope->json.getString("kind").value_or("");
  if (file.kind != kCertificateKindRelay && file.kind != kCertificateKindBeacon) {
    return Error("a certificate this app does not know: " + (file.kind.empty() ? std::string("(no kind)") : file.kind));
  }
  file.note = envelope->json.getString("note").value_or("");
  auto bytes = Base64Decode(envelope->json.getString("certificate_b64").value_or(""));
  if (!bytes || bytes->empty()) {
    return Error("the certificate file holds no certificate");
  }
  file.certificate = std::move(*bytes);
  return file;
}

} // namespace pp::core
