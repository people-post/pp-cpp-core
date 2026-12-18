#include "core/net/RelayStoreSignPayload.h"

#include "core/net/RelaySignBytes.h"

namespace pp::core {

namespace {

/** `account_id`, the 33 bytes of the id, `timestamp`. */
std::vector<uint8_t> BuildAccountBlobSignBytes(const char* domain, const std::string& audience,
                                               const std::string& account_id, const BlobId& blob_id,
                                               const int64_t timestamp, const pp::ExtArea& ext) {
  if (blob_id.empty()) {
    return {};
  }
  return BuildRelayCallBytes(domain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).Raw(blob_id.raw()).I64(timestamp); });
}

} // namespace

std::vector<uint8_t> BuildStoreHoldSignBytes(const std::string& audience, const std::string& account_id,
                                             const BlobId& blob_id, const uint64_t byte_length, const int64_t until,
                                             const StoreRead read, const int64_t timestamp, const pp::ExtArea& ext) {
  if (blob_id.empty()) {
    return {};
  }
  return BuildRelayCallBytes(kRelayStoreHoldDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Raw(blob_id.raw()).U64(byte_length).I64(until).U8(static_cast<uint8_t>(read)).I64(timestamp);
  });
}

std::vector<uint8_t> BuildStoreReleaseSignBytes(const std::string& audience, const std::string& account_id,
                                                const BlobId& blob_id, const int64_t timestamp,
                                                const pp::ExtArea& ext) {
  return BuildAccountBlobSignBytes(kRelayStoreReleaseDomain, audience, account_id, blob_id, timestamp, ext);
}

std::vector<uint8_t> BuildStoreListSignBytes(const std::string& audience, const std::string& account_id,
                                             const std::string& after, const uint64_t limit, const int64_t timestamp,
                                             const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayStoreListDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Utf8(after).U64(limit).I64(timestamp);
  });
}

std::vector<uint8_t> BuildStorePutSignBytes(const std::string& audience, const std::string& account_id,
                                            const BlobId& blob_id, const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildAccountBlobSignBytes(kRelayStorePutDomain, audience, account_id, blob_id, timestamp, ext);
}

std::vector<uint8_t> BuildStoreGetSignBytes(const std::string& audience, const std::string& account_id,
                                            const BlobId& blob_id, const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildAccountBlobSignBytes(kRelayStoreGetDomain, audience, account_id, blob_id, timestamp, ext);
}

} // namespace pp::core
