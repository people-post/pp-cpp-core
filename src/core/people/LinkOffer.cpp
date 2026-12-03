#include "core/people/LinkOffer.h"

#include "core/types/CommonNames.h"
#include "common/Utilities.h"

namespace pp::core {

Roe<LinkOffer::Shown> LinkOffer::Begin(const int64_t now_ms) {
  auto keys = LinkOfferKeys::Generate();
  if (!keys) {
    return keys.error();
  }
  auto offer = LinkOfferBytes(keys->public_key());
  if (!offer) {
    return offer.error();
  }
  std::lock_guard lock(mutex_);
  ForgetLocked();
  keys_ = std::move(*keys);
  offer_ = std::move(*offer);
  expires_at_ms_ = now_ms + kLinkWindowMs;
  live_until_mono_ms_ = MonoNowLocked() + kLinkWindowMs;
  return Shown{.offer = offer_,
               .text = LinkPayloadText(kLinkOfferTextPrefix, offer_),
               .code = LinkConfirmationCode(offer_),
               .expires_at_ms = expires_at_ms_};
}

std::optional<LinkOffer::Shown> LinkOffer::Current() {
  std::lock_guard lock(mutex_);
  if (!LiveLocked()) {
    return std::nullopt;
  }
  return Shown{.offer = offer_,
               .text = LinkPayloadText(kLinkOfferTextPrefix, offer_),
               .code = LinkConfirmationCode(offer_),
               .expires_at_ms = expires_at_ms_};
}

Roe<LinkBundle> LinkOffer::Open(const std::span<const uint8_t> reply, const int64_t now_ms) {
  std::lock_guard lock(mutex_);
  if (!LiveLocked()) {
    return MakeLinkError(LinkError::Expired, "link: no one-time key (gone, or its 15 minutes passed)");
  }
  return OpenLinkReply(offer_, keys_, reply, now_ms);
}

void LinkOffer::Forget() {
  std::lock_guard lock(mutex_);
  ForgetLocked();
}

void LinkOffer::ForgetLocked() {
  keys_.Wipe();
  offer_.clear();
  expires_at_ms_ = 0;
  live_until_mono_ms_ = 0;
}

void LinkOffer::SetMonotonicClockForTest(std::function<int64_t()> clock) {
  std::lock_guard lock(mutex_);
  mono_clock_ = std::move(clock);
}

int64_t LinkOffer::MonoNowLocked() const {
  return mono_clock_ ? mono_clock_() : util::MonotonicNowMs();
}

bool LinkOffer::LiveLocked() {
  if (keys_.empty()) {
    return false;
  }
  if (MonoNowLocked() >= live_until_mono_ms_) {
    ForgetLocked();
    return false;
  }
  return true;
}

} // namespace pp::core
