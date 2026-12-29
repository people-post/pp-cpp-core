#include "core/net/RegistrationSignPayload.h"

#include "core/crypto/TypedBlob.h"
#include "core/net/RelaySignBytes.h"

#include "core/crypto/CryptoUtil.h"

namespace pp::core {

namespace {

/** A typed blob as it was read: its id byte, then the algorithm's bytes. */
ByteVector TypedBytes(const TypedRead& read) {
  ByteVector bytes{read.alg_id};
// GCC 12 at -O2 and up warns falsely that this insert into a one-byte vector reads and writes out of bounds
// (-Warray-bounds, -Wstringop-overread, inside the standard library's memmove; GCC 13 does not): the code is right as
// written.
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 12
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
#pragma GCC diagnostic ignored "-Wstringop-overread"
#endif
  bytes.insert(bytes.end(), read.raw.begin(), read.raw.end());
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 12
#pragma GCC diagnostic pop
#endif
  return bytes;
}

} // namespace

std::vector<uint8_t> BuildRegistrationSignBytes(const std::string& audience, const std::string& challenge,
                                                const std::string& typed_public_key_b64,
                                                const std::string& typed_kem_public_key_b64, const int64_t timestamp,
                                                const pp::ExtArea& ext) {
  const TypedRead public_key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, typed_public_key_b64, "registration signing key");
  const TypedRead kem_public_key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kKemPublicKey, typed_kem_public_key_b64, "registration KEM key");
  if (!public_key.ok() || !kem_public_key.ok()) {
    return {};
  }
  return BuildRelayCallBytes(kRelayRegisterDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(challenge).Typed(TypedBytes(public_key)).Typed(TypedBytes(kem_public_key)).I64(timestamp);
  });
}

std::vector<uint8_t> BuildProfileUpdateSignBytes(const std::string& audience, const std::string& account_id,
                                                 const std::string& nickname, const int64_t timestamp,
                                                 const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayProfileDomain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).Utf8(nickname).I64(timestamp); });
}

std::vector<uint8_t> BuildAccountRevokeSignBytes(const std::string& audience, const std::string& account_id,
                                                 const std::string& registration_id, const int64_t timestamp,
                                                 const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayRevokeDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Utf8(registration_id).I64(timestamp);
  });
}

std::vector<uint8_t> BuildRelayHeartbeatSignBytes(const std::string& audience, const std::string& account_id,
                                                  const std::string& peer_id, const std::string& state,
                                                  const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayHeartbeatDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Utf8(peer_id).Utf8(state).I64(timestamp);
  });
}

std::vector<uint8_t> BuildLlmTokenRenewSignBytes(const std::string& audience, const std::string& account_id,
                                                 const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayLlmTokenDomain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).I64(timestamp); });
}

std::vector<uint8_t> BuildRelayReceiptRenewSignBytes(const std::string& audience, const std::string& account_id,
                                                     const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayReceiptDomain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).I64(timestamp); });
}

std::vector<uint8_t> BuildRelayInviteRevokeSignBytes(const std::string& audience, const std::string& account_id,
                                                     const std::string& invitee_account_id, const bool delete_mail,
                                                     const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayInviteRevokeDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Utf8(invitee_account_id).U8(delete_mail ? 1 : 0).I64(timestamp);
  });
}

std::vector<uint8_t> BuildRelayOwnerStatusSignBytes(const std::string& audience, const std::string& account_id,
                                                    const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayOwnerStatusDomain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).I64(timestamp); });
}

std::vector<uint8_t> BuildRelayOwnerMembersSignBytes(const std::string& audience, const std::string& account_id,
                                                     const std::string& after, const int64_t timestamp,
                                                     const pp::ExtArea& ext) {
  return BuildRelayCallBytes(kRelayOwnerMembersDomain, audience, ext,
                             [&](SignedBytesWriter& out) { out.Utf8(account_id).Utf8(after).I64(timestamp); });
}

std::vector<uint8_t> BuildRelayClaimSignBytes(const std::string& audience, const std::string& account_id,
                                              const std::string& typed_public_key_b64, const std::string& secret,
                                              const std::string& certificate_b64, const int64_t timestamp,
                                              const pp::ExtArea& ext) {
  const TypedRead public_key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, typed_public_key_b64, "claiming account key");
  const auto certificate = Base64Decode(certificate_b64);
  if (!public_key.ok() || !certificate || certificate->empty()) {
    return {};
  }
  return BuildRelayCallBytes(kRelayClaimDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Utf8(account_id).Typed(TypedBytes(public_key)).Utf8(secret).Bytes(*certificate).I64(timestamp);
  });
}

std::vector<uint8_t> BuildRelayPayQuoteSignBytes(const std::string& audience, const std::string& typed_public_key_b64,
                                                 const uint64_t periods, const int64_t timestamp,
                                                 const pp::ExtArea& ext) {
  const TypedRead public_key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, typed_public_key_b64, "paying account key");
  if (!public_key.ok()) {
    return {};
  }
  return BuildRelayCallBytes(kRelayPayQuoteDomain, audience, ext, [&](SignedBytesWriter& out) {
    out.Typed(TypedBytes(public_key)).U64(periods).I64(timestamp);
  });
}

} // namespace pp::core
