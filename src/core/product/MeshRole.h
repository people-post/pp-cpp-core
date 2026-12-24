#pragma once

#include "core/product/DeploymentProfile.h"
#include "core/product/MeshConfig.h"
#include "core/types/MultiaddrPeerId.h"

#include <cstddef>
#include <string>
#include <vector>

namespace pp::core {

/**
 * L0 org backend seed ADP multiaddrs.
 * The org's serving nodes must pin `amp_udp_port=443`. Change rarely when ops cuts long-lived seeds;
 * runtime mesh services prefer HTTP `GET /v1/mesh/nodes` (then this list).
 */
inline constexpr const char* kDefaultMeshBootstrapPeers[] = {
    // The org relays the directory listed on 2026-10-31 (after the 2026-10-30 fleet move), on wire v2 (an address says
    // its wire version).
    // Three of them are paused (kPausedMeshBootstrapPeers).
    "/ip4/34.233.23.235/udp/443/adp/2/p2p/QmZyhSEd95N31Az5Fvr9ZJ9Ugarzy5B1pbFfuUXtxEC9Cv",
    "/ip4/35.158.70.252/udp/443/adp/2/p2p/Qmc1TDTb6K4ymGNKMBHG6c45kxu7qA7TtCXdDfZxupStTj",
    "/ip4/15.164.114.146/udp/443/adp/2/p2p/QmWpQr3JEyeEVbePLmvRe1onbuM4dwhPG1P5Lo8Su3r97y",
    "/ip4/3.1.86.213/udp/443/adp/2/p2p/QmW9utyUR2S9N8Avite7aiS4LCcb2w6fJcd3PzyM2ozL5j",
};
inline constexpr std::size_t kDefaultMeshBootstrapPeerCount =
    sizeof(kDefaultMeshBootstrapPeers) / sizeof(kDefaultMeshBootstrapPeers[0]);

/**
 * Seeds out of service for now, addresses and PeerIds kept as they were: ops disabled them in 2026-12 and may bring
 * them back. NormalizeMeshConfig strips them from a config.json, as it strips retired seeds, so a device does not
 * spend its first dials on a door that does not answer. To bring one back, move it into kDefaultMeshBootstrapPeers.
 */
inline constexpr const char* kPausedMeshBootstrapPeers[] = {
    "/ip4/50.18.237.202/udp/443/adp/2/p2p/QmdyKbzCcjUe89Go4oB8nb2gRFCjDCP3bZCRTLkMUdkFkw",
    "/ip4/54.217.120.211/udp/443/adp/2/p2p/QmRmTERfW4NbMf8Seu6WyNg68j6sfXWtsKoDdLHVoMVhnv",
    "/ip4/57.181.254.92/udp/443/adp/2/p2p/QmXYY8waMbbuh4cpUXtKiwum8G6no8BKuEmCxFhS1hGwS1",
};
inline constexpr std::size_t kPausedMeshBootstrapPeerCount =
    sizeof(kPausedMeshBootstrapPeers) / sizeof(kPausedMeshBootstrapPeers[0]);

/** First default seed (compat / single-seed call sites). */
inline constexpr const char* kDefaultMeshBootstrapPeer = kDefaultMeshBootstrapPeers[0];

/**
 * Retired L0 seed PeerIds (ops cut). NormalizeMeshConfig strips matching bootstrap MAs so
 * upgrades do not keep dialing a dead door from an old config.json.
 */
inline constexpr const char* kRetiredMeshBootstrapPeerIds[] = {
    "12D3KooWCmqCKgBL47m25WzUgiAPayf3GqKiRosmPvAqp2MQUFYR", // was 3.208.41.58
    "QmbgShE3J3G6fvEHqwTS5ooQiFnYn46rzn6cTexUGWdWaj",       // was 54.198.185.139 (destroyed 2026-10-30)
    "Qmd2m4skBPf7YjPaAKcnhPuhzRv6wEnsf9QheZRANYGuM7",       // was 44.218.209.223 (destroyed 2026-10-30)
};
inline constexpr std::size_t kRetiredMeshBootstrapPeerIdCount =
    sizeof(kRetiredMeshBootstrapPeerIds) / sizeof(kRetiredMeshBootstrapPeerIds[0]);

/** Mobile → Client; desktop → Node iff node_enabled. */
MeshRole ResolveMeshRole(const MeshConfig& config);

/**
 * Whether the compiled seeds (kDefaultMeshBootstrapPeers) belong to backend `env`'s network in a build of `kind`: the
 * production network's, that is `Prod`, and a store build's `Custom` (on the same network). Staging, dev and a tester
 * build's custom backend take their seeds from their own mesh node list (BackendTable::mesh_nodes_url) instead.
 */
bool CompiledMeshSeedsServe(BackendEnv env, BuildKind kind);

/**
 * Strip retired and paused seeds from bootstrap_peers. Where the compiled seeds serve the backend
 * (CompiledMeshSeedsServe), fill an empty list with them; elsewhere strip them too, so a config.json written against
 * another backend does not dial its seeds, and leave the list empty when nothing else is configured.
 */
void NormalizeMeshConfig(MeshConfig& config, BackendEnv env, BuildKind kind = ThisBuildKind());

/** NormalizeMeshConfig for a backend the compiled seeds serve (a production node, or a caller with no backend). */
void NormalizeMeshConfig(MeshConfig& config);

} // namespace pp::core
