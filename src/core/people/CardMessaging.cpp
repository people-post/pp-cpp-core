#include "core/people/CardMessaging.h"
#include "common/LogText.h"

namespace pp::core {

Roe<AccountCard> VerifyCardMessaging(const CardMessaging& messaging, const int64_t now_ms) {
  if (!messaging.account_card) {
    return Error("the entry carries no account card: fetch it for " + logging::LogId(messaging.account_id));
  }
  AccountCard card;
  const SignedReceipt received = ReceiveAccountCard(*messaging.account_card, now_ms, &card);
  if (!received.accepted()) {
    return received.ToError();
  }
  if (card.keys.account_id != messaging.account_id) {
    return Error("the account card is another account's");
  }
  return card;
}

Roe<CardRead> ReadCardFileChecked(const std::string_view text, const int64_t now_ms) {
  return ReadCardFile(text, now_ms, [](const CardMessaging& messaging, const int64_t at) -> Roe<void> {
    auto verified = VerifyCardMessaging(messaging, at);
    if (!verified) {
      return verified.error();
    }
    return {};
  });
}

} // namespace pp::core
