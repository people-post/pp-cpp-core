#include "core/types/SchemaVersion.h"

#include <gtest/gtest.h>

TEST(SchemaVersionTest, AcceptsCurrentSchemaVersion) {
  pp::core::Object good;
  good.set("schema_version", static_cast<int64_t>(pp::core::SchemaVersion::kCurrentSchemaVersion));
  const auto result =
      pp::core::SchemaVersion::Validate(good, pp::core::SchemaVersion::kCurrentSchemaVersion, "good.json");
  EXPECT_TRUE(static_cast<bool>(result));
}

TEST(SchemaVersionTest, RejectsUnsupportedSchemaVersion) {
  pp::core::Object bad;
  bad.set("schema_version", static_cast<int64_t>(99));
  const auto result = pp::core::SchemaVersion::Validate(bad, 1, "test.json");
  EXPECT_TRUE(result.isError());
}

TEST(SchemaVersionTest, RejectsMissingSchemaVersion) {
  const pp::core::Object missing;
  const auto result = pp::core::SchemaVersion::Validate(missing, 1, "missing.json");
  EXPECT_TRUE(result.isError());
}
