#include "core/people/CardMessaging.h"

namespace pp::core {

Roe<AccountCard> VerifyCardMessaging(const CardMessaging& messaging, const int64_t now_ms) {
  if (!messaging.account_card) {
    return Error("the entry carries no account card: fetch it for " + messaging.account_id);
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

} // namespace pp::core
