#include "core/payment/PaymentTypes.h"

#include <gtest/gtest.h>

namespace {

TEST(PaymentTypesTest, OneUnitAndNoRailsYet) {
  EXPECT_STREQ(pp::core::kPaymentCurrencyId, "pp_credit");
  EXPECT_FALSE(pp::core::PaymentRailsAvailable());
  EXPECT_TRUE(pp::core::CanPayAmount(0));
  EXPECT_FALSE(pp::core::CanPayAmount(1)) << "a positive amount waits for settlement";
}

TEST(PaymentTypesTest, AnOfferMeetsAFloorAtOrAboveIt) {
  EXPECT_TRUE(pp::core::OfferMeetsFloor(0, 0));
  EXPECT_TRUE(pp::core::OfferMeetsFloor(5, 5));
  EXPECT_FALSE(pp::core::OfferMeetsFloor(4, 5));
  EXPECT_FALSE(pp::core::OfferMeetsFloor(-1, 0));
}

} // namespace
