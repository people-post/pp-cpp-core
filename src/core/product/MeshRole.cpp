#include "core/product/MeshRole.h"

#include "core/product/Platform.h"
#include "mesh/types/MeshHopDial.h"

#include <algorithm>
#include <unordered_set>

namespace pp::core {

MeshRole ResolveMeshRole(const MeshConfig& config) {
  return MeshRoleOf(EffectiveMeshConfig(config, Platform::IsMobile()));
}

bool CompiledMeshSeedsServe(const BackendEnv env, const BuildKind kind) {
  return env == BackendEnv::Prod || (env == BackendEnv::Custom && kind == BuildKind::Store);
}

void NormalizeMeshConfig(MeshConfig& config, const BackendEnv env, const BuildKind kind) {
  const bool compiled_serve = CompiledMeshSeedsServe(env, kind);
  if (!config.bootstrap_peers.empty()) {
    std::unordered_set<std::string> dropped;
    dropped.reserve(kRetiredMeshBootstrapPeerIdCount + kPausedMeshBootstrapPeerCount + kDefaultMeshBootstrapPeerCount);
    for (std::size_t i = 0; i < kRetiredMeshBootstrapPeerIdCount; ++i) {
      dropped.insert(kRetiredMeshBootstrapPeerIds[i]);
    }
    for (std::size_t i = 0; i < kPausedMeshBootstrapPeerCount; ++i) {
      dropped.insert(PeerIdFromMultiaddr(kPausedMeshBootstrapPeers[i]));
    }
    if (!compiled_serve) {
      for (std::size_t i = 0; i < kDefaultMeshBootstrapPeerCount; ++i) {
        dropped.insert(PeerIdFromMultiaddr(kDefaultMeshBootstrapPeers[i]));
      }
    }
    config.bootstrap_peers.erase(std::remove_if(config.bootstrap_peers.begin(), config.bootstrap_peers.end(),
                                                [&dropped](const std::string& ma) {
                                                  const std::string peer_id = PeerIdFromMultiaddr(ma);
                                                  return !peer_id.empty() && dropped.count(peer_id) > 0;
                                                }),
                                 config.bootstrap_peers.end());
  }
  if (!compiled_serve || !config.bootstrap_peers.empty()) {
    return;
  }
  config.bootstrap_peers.reserve(kDefaultMeshBootstrapPeerCount);
  for (std::size_t i = 0; i < kDefaultMeshBootstrapPeerCount; ++i) {
    config.bootstrap_peers.emplace_back(kDefaultMeshBootstrapPeers[i]);
  }
}

void NormalizeMeshConfig(MeshConfig& config) {
  NormalizeMeshConfig(config, BackendEnv::Prod, BuildKind::Store);
}

} // namespace pp::core
