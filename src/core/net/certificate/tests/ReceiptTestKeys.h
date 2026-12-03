#pragma once

// The provider receipt's test world (pp-specs contracts/relay/PROVIDER_RECEIPT.md § Vector cases), from fixed seeds:
// a provider account (0x21) that owns a relay at home (operator 0x25, 1 of 1; transport 0x26; signing 0x27; its
// certificate version 2 names the provider as `owner`, and the provider's card lists it in `owned_relays`), an admitted
// account (0x22) with one device (0x23), and another account (0x24). ML-DSA-65 keys from 32 bytes of the seed byte;
// each account's ML-KEM key from 64 bytes of it. Cards list the account key as a device where the contract names none.

#include "core/net/certificate/ProviderReceipt.h"
#include "core/net/certificate/RelayCertificate.h"
#include "core/net/certificate/RelayOwnership.h"
#include "core/people/AccountCard.h"
#include "core/people/CardKeys.h"
#include "core/people/OwnedRelays.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/HybridKem.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/TypedBlob.h"

#include "crypto/PeerId.h"

#include <cstdint>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core::test {

/** The clock every case reads at (2026-12-02T00:00:00Z). */
inline constexpr int64_t kReceiptNowMs = 1796169600000;
inline constexpr int64_t kReceiptDayMs = 24LL * 60 * 60 * 1000;
inline constexpr int64_t kReceiptMinuteMs = 60LL * 1000;

/** One key from a seed: its ML-DSA-65 pair (and, for an account, its ML-KEM key). */
struct SeededKey {
  std::string name;
  uint8_t seed = 0;
  MlDsaKeyPair signing;
  ByteVector kem_public;
  /** Typed, standard base64. */
  std::string typed_key_b64;
  /** `account:…` of the signing key. */
  std::string account_id;
  std::string peer_id;

  static SeededKey Of(const std::string& name, const uint8_t seed) {
    SeededKey key{.name = name, .seed = seed};
    key.signing = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::crypto::kMlDsa65SeedBytes, seed)).value();
    key.kem_public = HybridKem::GenerateKeyPairFromSeed(ByteVector(64, seed)).value().public_key;
    key.typed_key_b64 = Base64Encode(TypedSigningPublicKey(key.signing.public_key).value());
    key.account_id = AccountIdFromMlDsaPublicKey(key.signing.public_key).value();
    key.peer_id = pp::crypto::PeerIdFromMlDsaPublicKey(key.signing.public_key).value();
    return key;
  }

  ByteVector Typed() const { return TypedSigningPublicKey(signing.public_key).value(); }

  /** Signs as a registrar's signer does: the raw signature, base64. */
  ProviderBytesSigner Signer() const {
    const ByteVector secret = signing.secret_key;
    return [secret](const ByteVector& bytes) -> Roe<std::string> {
      auto signature = MlDsa::Sign(secret, bytes);
      if (!signature) {
        return signature.error();
      }
      return Base64Encode(*signature);
    };
  }

  /** This key as a device on a card (its own KEM key). */
  AccountCardDevice Device() const {
    return AccountCardDevice{
        .peer_id = peer_id,
        .signing_public_key_b64 = typed_key_b64,
        .kem_public_key_b64 = TypedKeyB64(pp::crypto::BlobKind::kKemPublicKey, Base64Encode(kem_public)).value()};
  }

  /** This account's card at `issued_at`, listing `devices`, with `ext`. */
  AccountCard Card(const std::vector<AccountCardDevice>& devices, const pp::ExtArea& ext = {},
                   const int64_t issued_at = kReceiptNowMs - kReceiptDayMs) const {
    const ByteVector secret = signing.secret_key;
    const AccountRawSignFn sign = [secret](const ByteVector& bytes) -> Roe<std::string> {
      auto signature = MlDsa::Sign(secret, bytes);
      if (!signature) {
        return signature.error();
      }
      return Base64Encode(*signature);
    };
    AccountCard card{
        .keys = MakeKeyCard(account_id, Base64Encode(signing.public_key), Base64Encode(kem_public), sign).value(),
        .nickname = name,
        .devices = devices,
        .issued_at = issued_at,
        .ext = ext};
    return SignAccountCard(std::move(card), sign).value();
  }
};

struct ReceiptWorld {
  SeededKey provider = SeededKey::Of("provider", 0x21);
  SeededKey account = SeededKey::Of("account", 0x22);
  SeededKey device = SeededKey::Of("device", 0x23);
  SeededKey other = SeededKey::Of("other", 0x24);
  SeededKey relay_operator = SeededKey::Of("relay_operator", 0x25);
  SeededKey relay_transport = SeededKey::Of("relay_transport", 0x26);
  SeededKey relay_signing = SeededKey::Of("relay_signing", 0x27);
  OperatorSet operators = MakeOperatorSet(1, {relay_operator.Typed()}).value();
  RelayId relay_id = operators.Id();

  /**
   * The relay's certificate version 2 (the Amp binding, no origin), `sequence`, naming `owner`; expiring at
   * `expires_at` (0: never) and certifying `signing` (null: the relay's signing key 0x27).
   */
  ByteVector CertificateBlob(const uint64_t sequence, const std::string& owner, const int64_t expires_at = 0,
                             const SeededKey* signing = nullptr) const {
    RelayCertificateBody body;
    body.version = kRelayCertificateVersion2;
    body.founding = operators;
    body.sequence = sequence;
    body.issued_at = kReceiptNowMs - 2 * kReceiptDayMs;
    body.expires_at = expires_at;
    body.transport_key = relay_transport.Typed();
    body.signing_key = (signing != nullptr ? *signing : relay_signing).Typed();
    body.bindings = kRelayBindingAmp;
    body.ext = WithRelayOwner({}, owner).value();
    return SignRelayCertificate(body,
                                {OperatorSigner{.signer_index = 0, .secret_key = relay_operator.signing.secret_key}})
        .value();
  }
  /** That certificate as a service holds it (read by a version 2 reader). */
  static RelayCertificate Held(const ByteVector& blob) {
    return ReceiveRelayCertificate(blob, RelayId{}, kReceiptNowMs, kRelayCertificateVersion2).certificate.value();
  }

  /** The provider's card: its key as its device, `owned_relays` listing the relay (or not). */
  AccountCard ProviderCard(const bool lists_relay = true) const {
    return provider.Card({provider.Device()}, lists_relay ? WithOwnedRelays({}, {relay_id}).value() : pp::ExtArea{});
  }
  /** The admitted account's newest card: listing its device (or, newer, only its account key as a device). */
  AccountCard AccountCardListingDevice(const bool lists_device = true) const {
    return lists_device ? account.Card({device.Device()}) : account.Card({account.Device()}, {}, kReceiptNowMs);
  }

  /** A relay service of the provider: its card, and its relay's certificate naming `owner`. */
  ProviderAuthority Authority(const bool lists_relay = true, const std::string& owner = "") const {
    const std::string named = owner.empty() ? provider.account_id : owner;
    return ProviderAuthorityFromCard(ProviderCard(lists_relay), {Held(CertificateBlob(1, named))}, kReceiptNowMs)
        .value();
  }

  ProviderReceiptSigner RelaySigner() const { return ProviderReceiptSigner{.relay = relay_id}; }
};

/** The world, made once per test binary (keys are slow to make). */
inline const ReceiptWorld& World() {
  static const ReceiptWorld world;
  return world;
}

/** `000102…0f`. */
inline ProviderReceiptId FixedReceiptId() {
  ProviderReceiptId id{};
  for (size_t i = 0; i < id.size(); ++i) {
    id[i] = static_cast<uint8_t>(i);
  }
  return id;
}

} // namespace pp::core::test
