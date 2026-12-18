#pragma once

#include "core/people/AccountCard.h"

#include "common/Error.h"
#include "common/ExtArea.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The account card's `device_features` entry (pp-specs contracts/relay/CARD_ENTRIES.md § device_features): what each
 * of the account's devices can do, so a contact's app knows before it sends whether every device will understand.
 *
 *   value = u8 n ‖ n × u32 BE features          n = the card's device count; the i-th is the i-th device's
 *
 * Non-critical. An entry whose n is not the card's device count reads as no entry. Bits other than those named here
 * are reserved: a device writes them 0, and a reader ignores what it does not know.
 */
inline constexpr uint16_t kDeviceFeaturesEntryType = 0x0007;
/** Bit 0: reads a message's file reference of version 2, and fetches a blob from a store by its id. */
inline constexpr uint32_t kDeviceFeatureFileRefV2 = 1u << 0;
/** Bit 1: speaks the file ask (asks for a file it cannot get, answers such an ask, keeps the place it is told). */
inline constexpr uint32_t kDeviceFeatureFileAsk = 1u << 1;

/**
 * Each device's features in an extension area's entry, for a card of `device_count` devices: nullopt when there is
 * no entry, or its n is not `device_count`, or it is not `u8 n ‖ n × u32` (each read as no entry).
 */
std::optional<std::vector<uint32_t>> ReadDeviceFeatures(const pp::ExtArea& ext, size_t device_count);
/** Each of `card`'s devices' features, in its device order; nullopt when the card has no entry that reads. */
std::optional<std::vector<uint32_t>> DeviceFeaturesOf(const AccountCard& card);
/**
 * The account `card` is the newest card of has every bit of `features`: the card has the entry and every device's
 * features hold them. False with no entry, no device, or one device without one of them.
 */
bool AccountHasFeatures(const AccountCard& card, uint32_t features);
/**
 * `ext` with its `device_features` entry set to `features`, one per device in the card's order (its other entries
 * kept); an empty list removes the entry. Refused: more than 255 devices, or the area full.
 */
Roe<pp::ExtArea> WithDeviceFeatures(const pp::ExtArea& ext, const std::vector<uint32_t>& features);

} // namespace pp::core
