#pragma once

#include "core/people/AccountCard.h"
#include "core/people/card/Card.h"

#include "common/Error.h"

#include <cstdint>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * A card's `messaging` entry with its account card (pp-specs contracts/sharing/CARD.md § messaging): the card verifies
 * as ACCOUNT_CARD says (ReceiveAccountCard at `now_ms`) and is `account_id`'s, else the entry is refused. The verified
 * card is what the reader shows and keeps. An entry without one is the reader's to fetch for `account_id`: an error
 * here.
 */
Roe<AccountCard> VerifyCardMessaging(const CardMessaging& messaging, int64_t now_ms);

} // namespace pp::core
