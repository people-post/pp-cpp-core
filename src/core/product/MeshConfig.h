#pragma once

#include "mesh/types/AddressDisclosure.h"
#include "mesh/types/MeshConfigTypes.h"
#include "mesh/types/MeshLimits.h"

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {

/**
 * A live path's timers: its heartbeats, its silence before failing over and before it is lost, and its migration's
 * timeout (pp-specs programs/dependency-graph DG008, § 2.6). Read from the same `mesh.limits` keys as MeshLimits'
 * (`active_heartbeat_ms` and so on), and filled beside them until core's next major. Unset: the live session's own
 * default.
 */
struct PathTimers {
  /** A heartbeat on the active path at least this often, and on a standby. */
  std::optional<std::chrono::milliseconds> active_heartbeat;
  std::optional<std::chrono::milliseconds> standby_heartbeat;
  /** The active path's silence before failing over to a standby, and before it counts as lost. */
  std::optional<std::chrono::milliseconds> active_silence_failover;
  std::optional<std::chrono::milliseconds> active_silence_lost;
  /** How long a migration's handshake may take once its control channel is open. */
  std::optional<std::chrono::milliseconds> migrate_timeout;
};

/**
 * The mesh slice of the app's config, as values: the app reads it from its config file and passes it to what runs
 * the mesh.
 */
struct MeshConfig {
  /** Desktop opt-out of Node; ignored on mobile (always Client). */
  bool node_enabled = true;
  /**
   * Seed / bootstrap dial targets (must include /p2p/<PeerId>).
   * Empty → NormalizeMeshConfig fills hardcoded L0 defaults.
   * Config file overrides hardcoded. Runtime hops prefer HTTP directory /
   * last-good disk cache (`mesh_directory_nodes.json`) ahead of this list.
   */
  std::vector<std::string> bootstrap_peers;
  /**
   * Public multiaddrs published to directory. Never use 0.0.0.0.
   * A serving node's mesh_node renew uses these; an app's person register may use the listen set.
   */
  std::vector<std::string> advertise_multiaddrs;
  /**
   * When true, register/renew as entity_kind=mesh_node with local capabilities.
   * Default false (an app). A serving node enables it via env/config when advertising.
   */
  bool mesh_publish = false;
  /**
   * With mesh_publish: also send a signed liveness heartbeat to the directory every 5 minutes (a serving node). Off by
   * default — it tells the directory, and through its listing anyone, when this node is up and from which
   * address; meant for org-run seeds.
   */
  bool mesh_heartbeat = false;
  /**
   * Prefer contacts then org seed for circuit/media hop pick.
   * On volunteer desktop Nodes, also prefer serving contacts (limit strangers).
   */
  bool prefer_contacts_for_routing = true;
  /**
   * Who may learn this device's IP address: everyone / contacts / friendly / nobody. Others reach us through a
   * relay. The Node role is always `everyone`.
   */
  mesh::DirectAudience direct_connections = mesh::DirectAudience::Contacts;
  /**
   * Relays see both ends' addresses. When true, only the configured org seeds
   * and Friendly contacts' nodes may relay, park, introduce punches or carry call media for us —
   * not directory volunteers or DHT-discovered nodes.
   */
  bool trusted_relays_only = false;
  /**
   * Relays that say they run an older node than this (or say nothing) are tried after the others, never
   * dropped. Raised as a node rollout progresses; empty = no floor.
   */
  std::string preferred_min_node_version;
  /**
   * Desktop: keep a reservation on the mesh seeds so contacts can reach this device by its PeerId with no
   * relay. Costs a little traffic and tells the seeds when it is online;
   * phones are woken by push instead.
   */
  bool reachable_without_relay = false;
  /**
   * Peer mesh on/off. When true, the mesh host hard-requires the Amp UDP bind.
   * When false, peer mesh underlay stays off. Requires device ML-DSA keys.
   */
  bool mesh_enabled = true;
  /** ADP UDP listen port for AmpStack; 0 = ephemeral. */
  int amp_udp_port = 0;
  /**
   * Call path mobility class: "auto" (classify from the network) or a
   * pinned "stationary" / "mobile" for dogfood and the hard lab. `--mobility=` overrides it.
   */
  std::string mobility = "auto";
  mesh::MeshCapabilities capabilities;
  mesh::MeshDhtConfig dht;
  mesh::MeshPricingConfig pricing;
  mesh::MediaRelayBudgetConfig media_relay_budget;
  /**
   * What this node takes on in the services it offers others (`mesh.capacity`: reservations, bridges, group calls;
   * 0 = the default). The link table's size is `limits.max_links` (v4.0; the old `mesh.capacity.links` is read into it).
   */
  mesh::MeshCapacityConfig capacity;
  /**
   * Overrides of the host's limits (`mesh.limits`, pp-cpp-mesh-types MeshLimits): the link table, Amp's budgets, the io
   * lane's turn budget and the live paths' timers. Each one set replaces the role preset's; unset keeps it.
   */
  mesh::MeshLimits limits;
  mesh::MediaRelayVideoConfig media_relay_video;
  /**
   * The live paths' timers, read from the same keys as `limits`' five and kept equal to them on read. A writer that
   * sets only these still has them written (under the same keys) where `limits` leaves them unset; a timer `limits`
   * sets is written as `limits` has it. So, until core's next major, a timer is cleared by clearing it in both.
   */
  PathTimers path_timers;
};

enum class MeshRole {
  Client,
  Node,
};

/** `config` as it applies on this device: a phone is always a client, whatever `node_enabled` says. */
inline MeshConfig EffectiveMeshConfig(MeshConfig config, const bool mobile) {
  if (mobile) {
    config.node_enabled = false;
  }
  return config;
}

/** The role an effective config says (EffectiveMeshConfig): a node when `node_enabled`. */
inline MeshRole MeshRoleOf(const MeshConfig& effective) {
  return effective.node_enabled ? MeshRole::Node : MeshRole::Client;
}

} // namespace pp::core
