#include "core/net/RelayMailboxSignPayload.h"

namespace pp::core {

namespace {

/** The inbox readers' layout: the requester, then one string (a cursor, a time). */
std::vector<uint8_t> BuildReaderSignBytes(const std::string& audience, const RelayApiOp op,
                                          const std::string& requester_account_id, const std::string& text,
                                          const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayApiBytes(audience, op, timestamp, ext,
                            [&](SignedBytesWriter& out) { out.Utf8(requester_account_id).Utf8(text); });
}

} // namespace

std::vector<uint8_t> BuildMailboxSendSignBytes(const std::string& audience, const std::string& sender_account_id,
                                               const std::string& recipient_account_id, const std::string& stream_id,
                                               const uint64_t index_key, const int64_t timestamp,
                                               const pp::ExtArea& ext) {
  return BuildRelayApiBytes(audience, RelayApiOp::Send, timestamp, ext, [&](SignedBytesWriter& out) {
    out.Utf8(sender_account_id).Utf8(recipient_account_id).Utf8(stream_id).U64(index_key);
  });
}

std::vector<uint8_t> BuildMailboxPollSignBytes(const std::string& audience, const std::string& requester_account_id,
                                               const std::string& cursor, const int64_t timestamp,
                                               const pp::ExtArea& ext) {
  return BuildReaderSignBytes(audience, RelayApiOp::PollInbox, requester_account_id, cursor, timestamp, ext);
}

std::vector<uint8_t> BuildMailboxAckSignBytes(const std::string& audience, const std::string& requester_account_id,
                                              const std::string& cursor, const int64_t timestamp,
                                              const pp::ExtArea& ext) {
  return BuildReaderSignBytes(audience, RelayApiOp::AckInbox, requester_account_id, cursor, timestamp, ext);
}

std::vector<uint8_t> BuildMailboxClearSignBytes(const std::string& audience, const std::string& requester_account_id,
                                                const std::string& before_created_at, const int64_t timestamp,
                                                const pp::ExtArea& ext) {
  return BuildReaderSignBytes(audience, RelayApiOp::ClearInbox, requester_account_id, before_created_at, timestamp,
                              ext);
}

std::vector<uint8_t> BuildMailboxStreamHistorySignBytes(const std::string& audience,
                                                        const MailboxStreamHistoryFields& fields,
                                                        const int64_t timestamp, const pp::ExtArea& ext) {
  return BuildRelayApiBytes(audience, RelayApiOp::StreamHistory, timestamp, ext, [&](SignedBytesWriter& out) {
    out.Utf8(fields.requester_account_id).Utf8(fields.sender_account_id).Utf8(fields.stream_id);
    uint8_t flags = 0;
    if (fields.min_index_key) {
      flags |= 0x01;
    }
    if (fields.max_index_key) {
      flags |= 0x02;
    }
    out.U8(flags);
    if (fields.min_index_key) {
      out.U64(*fields.min_index_key);
    }
    if (fields.max_index_key) {
      out.U64(*fields.max_index_key);
    }
    out.U64(fields.limit).U8(fields.descending ? 1 : 0);
  });
}

} // namespace pp::core
