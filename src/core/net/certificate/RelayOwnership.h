#pragma once

#include "core/net/certificate/RelayCertificate.h"

#include "core/crypto/CryptoTypes.h"
#include "core/crypto/RelayId.h"

#include "common/Error.h"
#include "common/ExtArea.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Who owns a relay (pp-specs contracts/relay/NODE_RELAY_RECORDS.md § Ownership; node-relay NR011), proven both ways:
 * the account's card lists the relay id in its `owned_relays` entry (lib/people/OwnedRelays.h), and the relay's
 * certificate (either version) names the account in its non-critical `owner` entry. The operator set signs the
 * certificate and the owner's account its card, so neither half alone makes an owner.
 *
 *   owner (0x0004, certificate)   value = LenUtf8 provider id (`account:…`; an organisation's id later)
 *   authority (0x0005)            reserved for an organisation's chain of authority, defined with organisation
 *                                 accounts: a reader that does not know it cannot resolve such a signer
 */
inline constexpr uint16_t kRelayOwnerEntryType = 0x0004;
inline constexpr uint16_t kAuthorityEntryType = 0x0005;
/** A provider id (and an account id in the provider's records) is at most this many bytes. */
inline constexpr size_t kMaxProviderIdBytes = 256;

/** A provider id or an account id in the provider's records: 1 to 256 bytes, no control character. */
bool IsProviderRecordId(std::string_view id);

/** The provider a certificate's `owner` entry names; none when it names none or the entry is malformed. */
std::optional<std::string> RelayCertificateOwner(const RelayCertificate& certificate);
/**
 * `ext` with its `owner` entry naming `provider` (its other entries kept), for a certificate body. Refused: an empty
 * provider, or one over 256 bytes.
 */
Roe<pp::ExtArea> WithRelayOwner(const pp::ExtArea& ext, const std::string& provider);
/**
 * Both halves agree: `owned_relays` (the provider's card's) lists the certificate's relay id, and the certificate's
 * `owner` names `provider`. The certificate must be one the reader accepted (ReceiveRelayCertificate).
 */
bool OwnsRelayBothWays(const std::string& provider, const std::vector<RelayId>& owned_relays,
                       const RelayCertificate& certificate);

/**
 * Signs bytes with one of the provider's keys (its account key: IdentityStore::SignBytes; a relay's signing key): a raw
 * ML-DSA-65 signature or a typed one, standard base64. What signs the provider's records (receipts, invites, offers).
 */
using ProviderBytesSigner = std::function<Roe<std::string>(const ByteVector& bytes)>;
/** `sign`'s answer over `bytes` as the typed signature a record carries, standard base64. */
Roe<std::string> SignAsProvider(const ProviderBytesSigner& sign, const ByteVector& bytes);

} // namespace pp::core
