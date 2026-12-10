#pragma once

#include <string>
#include <vector>

namespace pp::core {

// The product's L4 protocols on the mesh's links: wire ids, one list for every capability that serves or counts them.
// The capabilities name them in their own words too (kDirectChatProtocolId, kChatBlobProtocolId,
// kCallMediaDirectProtocolId…); the mesh itself never names them.

/** rpc-kind live chat — separate OPEN from history (handler ownership). */
inline constexpr const char* kRpcChatProtocolId = "/pp/rpc/chat/1.0.0";
/** rpc-kind peer history sync — separate OPEN from live chat. */
inline constexpr const char* kRpcHistoryProtocolId = "/pp/rpc/history/1.0.0";
/** rpc-kind peer-announce tips — separate OPEN from chat/history. */
inline constexpr const char* kRpcPeerAnnounceProtocolId = "/pp/rpc/peer-announce/1.0.0";
/** rpc-kind live broadcast ticket + ladder control. */
inline constexpr const char* kRpcBroadcastProtocolId = "/pp/rpc/broadcast/1.0.0";
/** rpc-kind relay protocol's Amp binding (pp-specs contracts/relay/AMP.md): a node relay's calls and `watch`. */
inline constexpr const char* kRpcRelayProtocolId = "/pp/rpc/relay/1.0.0";
/** blob-kind peer-direct attachment blobs. */
inline constexpr const char* kBlobProtocolId = "/pp/blob/1.0.0";
/** realtime-kind call media. */
inline constexpr const char* kRealtimeProtocolId = "/pp/realtime/1.0.0";
/** Asking a device for its account's card. */
inline constexpr const char* kAccountCardProtocolId = "/pp/account-card/1.0.0";

/**
 * The protocols the product serves on its mesh's links — direct chat, chat history, chat blobs, peer
 * announce, broadcast RPC, call media and account cards — advertised beside the mesh's own. A serving node
 * serves none of them.
 */
inline std::vector<std::string> ProductMeshProtocols() {
  return {kRpcChatProtocolId,      kRpcHistoryProtocolId, kBlobProtocolId,       kRpcPeerAnnounceProtocolId,
          kRpcBroadcastProtocolId, kRealtimeProtocolId,   kAccountCardProtocolId};
}

} // namespace pp::core
