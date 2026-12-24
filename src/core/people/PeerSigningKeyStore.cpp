#include "core/people/PeerSigningKeyStore.h"

#include "core/people/CardKeys.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "crypto/PeerId.h"
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

/**
 * The kinds of id a key is kept under, in identity's own words. They are the same spellings as the directory's
 * (people's tests hold them equal), so a contact's ids and the stores agree.
 */
constexpr char kAccountKind[] = "account";
constexpr char kPeerIdKind[] = "peer_id";

} // namespace

std::string PeerSigningKeyStore::MakeKey(const std::string& kind, const std::string& value) {
  return kind + '\0' + value;
}

bool PeerSigningKeyStore::Put(const std::string& peer_identity_kind, const std::string& peer_identity_value,
                              PeerSigningKeyRecord record) {
  auto public_key = RawSigningPublicKey(record.signing_public_key_b64); // typed; identities hash the raw key
  if (!public_key) {
    return false;
  }
  // Both self-certifying identities: an Account ID hashes the account key, a PeerId the device key.
  Roe<std::string> derived = Error("Not a self-certifying identity kind");
  if (peer_identity_kind == kAccountKind) {
    derived = AccountIdFromMlDsaPublicKey(*public_key);
  } else if (peer_identity_kind == kPeerIdKind) {
    derived = pp::crypto::PeerIdFromMlDsaPublicKey(*public_key);
  }
  if (!derived || *derived != peer_identity_value) {
    return false;
  }
  std::lock_guard lock(mutex_);
  keys_[MakeKey(peer_identity_kind, peer_identity_value)] = std::move(record);
  return true;
}

void PeerSigningKeyStore::PutUncheckedForTest(const std::string& peer_identity_kind,
                                              const std::string& peer_identity_value, PeerSigningKeyRecord record) {
  std::lock_guard lock(mutex_);
  keys_[MakeKey(peer_identity_kind, peer_identity_value)] = std::move(record);
}

std::optional<PeerSigningKeyRecord> PeerSigningKeyStore::Get(const std::string& peer_identity_kind,
                                                             const std::string& peer_identity_value) const {
  std::lock_guard lock(mutex_);
  const auto it = keys_.find(MakeKey(peer_identity_kind, peer_identity_value));
  if (it == keys_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void PeerSigningKeyStore::Clear() {
  std::lock_guard lock(mutex_);
  keys_.clear();
}

PeerSigningKeyResolver::PeerSigningKeyResolver(PeerSigningKeyStore& store) : store_(store) {}

Roe<PeerSigningKeyRecord> PeerSigningKeyResolver::Resolve(const std::string& peer_identity_kind,
                                                          const std::string& peer_identity_value) {
  const auto record = store_.Get(peer_identity_kind, peer_identity_value);
  if (!record) {
    return Error("Peer signing key not found");
  }
  return *record;
}

} // namespace pp::core
