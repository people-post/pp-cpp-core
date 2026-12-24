#include "core/people/PeerKemKeyStore.h"

#include "core/crypto/KemKeyBinding.h"
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

/**
 * The kinds of id a key is kept under, in identity's own words. They are the same spellings as the directory's
 * (people's tests hold them equal), so a contact's ids and the stores agree.
 */
constexpr char kAccountKind[] = "account";

} // namespace

std::string PeerKemKeyStore::MakeKey(const std::string& kind, const std::string& value) {
  return kind + '\0' + value; // a char: the string literal "\0" is empty (no separator)
}

bool PeerKemKeyStore::Put(const std::string& peer_identity_kind, const std::string& peer_identity_value,
                          PeerKemKeyRecord record) {
  if (peer_identity_kind != kAccountKind || !VerifyKemBinding(peer_identity_value, record.signing_public_key_b64,
                                                              record.kem_public_key_b64, record.kem_binding_b64)) {
    return false;
  }
  std::lock_guard lock(mutex_);
  keys_[MakeKey(peer_identity_kind, peer_identity_value)] = std::move(record);
  return true;
}

std::optional<PeerKemKeyRecord> PeerKemKeyStore::Get(const std::string& peer_identity_kind,
                                                     const std::string& peer_identity_value) const {
  std::lock_guard lock(mutex_);
  const auto it = keys_.find(MakeKey(peer_identity_kind, peer_identity_value));
  if (it == keys_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void PeerKemKeyStore::Clear() {
  std::lock_guard lock(mutex_);
  keys_.clear();
}

PeerKemKeyResolver::PeerKemKeyResolver(PeerKemKeyStore& store) : store_(store) {}

Roe<PeerKemKeyRecord> PeerKemKeyResolver::Resolve(const std::string& peer_identity_kind,
                                                  const std::string& peer_identity_value) {
  if (auto cached = store_.Get(peer_identity_kind, peer_identity_value)) {
    return *cached;
  }
  return Error("Peer KEM public key not found");
}

} // namespace pp::core
