#include "core/product/DeploymentProfile.h"

#include "core/base/testing/ScopedEnv.h"

#include <gtest/gtest.h>
#include <string>

namespace {

using pp::core::test::ScopedEnv;

/** PP_ORIGIN set to `value` (nullptr: unset), and the old PP_BROWSER_ORIGIN unset. */
class ScopedOrigin {
public:
  explicit ScopedOrigin(const char* value) : origin_("PP_ORIGIN", value), old_origin_("PP_BROWSER_ORIGIN", nullptr) {}

private:
  ScopedEnv origin_;
  ScopedEnv old_origin_;
};

} // namespace

TEST(DeploymentProfileTest, EnvOriginDerivesUrls) {
  ScopedOrigin origin("https://backend.example.test");
  EXPECT_EQ(pp::core::BackendOrigin(), "https://backend.example.test");
  EXPECT_EQ(pp::core::BackendLlmBaseUrl(), "https://backend.example.test/api/llm/v1");
  EXPECT_EQ(pp::core::BackendRelayBaseUrl(), "https://backend.example.test/api/relay");
  EXPECT_EQ(pp::core::BackendMcpUrl(), "https://backend.example.test/mcp");
}

TEST(DeploymentProfileTest, TrailingSlashIsTrimmed) {
  ScopedOrigin origin("https://backend.example.test//");
  EXPECT_EQ(pp::core::BackendOrigin(), "https://backend.example.test");
}

TEST(DeploymentProfileTest, EmptyEnvFallsBackToCompiledDefault) {
  ScopedOrigin origin("");
  pp::core::ResetActiveBackendForTest();
  const pp::core::CompiledOrigins compiled = pp::core::BuildCompiledOrigins();
  // No latch: the build's fallback — prod in a store build, the tester environment in a tester build.
  EXPECT_EQ(pp::core::BackendOrigin(),
            std::string(pp::core::CompiledOriginFor(pp::core::FallbackBackendIn(compiled), compiled)));
  if (!pp::core::IsTesterBuild()) {
    EXPECT_EQ(pp::core::BackendOrigin(), std::string(pp::core::CompiledDefaultOrigin()));
  }
}

// The variables were renamed (PP_BROWSER_* → PP_*): the new name wins, the old one alone is still read (warned once),
// neither is the compiled default as before.
TEST(DeploymentProfileTest, TheNewVariableNamesWinAndTheOldOnesAreStillRead) {
  ScopedEnv origin("PP_ORIGIN", "https://new.example.test");
  ScopedEnv old_origin("PP_BROWSER_ORIGIN", "https://old.example.test");
  ScopedEnv relay_id("PP_RELAY_ID", "relay:new");
  ScopedEnv old_relay_id("PP_BROWSER_RELAY_ID", "relay:old");
  ScopedEnv stream("PP_BACKEND_LLM_STREAM_URL", "http://127.0.0.1:9/new");
  ScopedEnv old_stream("PP_BROWSER_BRIEF_STREAM_URL", "http://127.0.0.1:9/old");
  pp::core::ResetActiveBackendForTest();
  EXPECT_EQ(pp::core::BackendOrigin(), "https://new.example.test");
  EXPECT_TRUE(pp::core::OriginEnvOverrideActive());
  EXPECT_EQ(pp::core::BackendRelayId(), "relay:new");
  EXPECT_EQ(pp::core::BackendLlmStreamUrlOverride(), "http://127.0.0.1:9/new");
}

TEST(DeploymentProfileTest, TheOldVariableNamesAloneAreStillRead) {
  ScopedEnv origin("PP_ORIGIN", nullptr);
  ScopedEnv old_origin("PP_BROWSER_ORIGIN", "https://old.example.test");
  ScopedEnv relay_id("PP_RELAY_ID", nullptr);
  ScopedEnv old_relay_id("PP_BROWSER_RELAY_ID", "relay:old");
  ScopedEnv stream("PP_BACKEND_LLM_STREAM_URL", nullptr);
  ScopedEnv old_stream("PP_BROWSER_BRIEF_STREAM_URL", "http://127.0.0.1:9/old");
  pp::core::ResetActiveBackendForTest();
  EXPECT_EQ(pp::core::BackendOrigin(), "https://old.example.test");
  EXPECT_TRUE(pp::core::OriginEnvOverrideActive());
  EXPECT_EQ(pp::core::BackendRelayId(), "relay:old");
  EXPECT_EQ(pp::core::BackendLlmStreamUrlOverride(), "http://127.0.0.1:9/old");
}

TEST(DeploymentProfileTest, NeitherVariableNameIsTheCompiledDefault) {
  ScopedEnv origin("PP_ORIGIN", nullptr);
  ScopedEnv old_origin("PP_BROWSER_ORIGIN", nullptr);
  ScopedEnv stream("PP_BACKEND_LLM_STREAM_URL", nullptr);
  ScopedEnv old_stream("PP_BROWSER_BRIEF_STREAM_URL", nullptr);
  pp::core::ResetActiveBackendForTest();
  const pp::core::CompiledOrigins compiled = pp::core::BuildCompiledOrigins();
  EXPECT_FALSE(pp::core::OriginEnvOverrideActive());
  EXPECT_EQ(pp::core::BackendOrigin(),
            std::string(pp::core::CompiledOriginFor(pp::core::FallbackBackendIn(compiled), compiled)));
  EXPECT_EQ(pp::core::BackendLlmStreamUrlOverride(), "");
}

// Compile-time origins as each build variant has them: the decisions take them as inputs, so every variant runs here.
constexpr pp::core::CompiledOrigins kNoOrigins{};
constexpr pp::core::CompiledOrigins kProdOnly{.prod = "https://prod.example.test/"};
constexpr pp::core::CompiledOrigins kProdAndStaging{.prod = "https://prod.example.test",
                                                    .staging = "https://staging.example.test"};

TEST(DeploymentProfileTest, NoOriginYieldsEmptyUrls) {
  const std::string origin = pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Prod, kNoOrigins);
  EXPECT_TRUE(origin.empty());
  EXPECT_TRUE(pp::core::BackendLlmBaseUrlFor(origin).empty());
  EXPECT_TRUE(pp::core::BackendRelayBaseUrlFor(origin).empty());
  EXPECT_TRUE(pp::core::BackendMcpUrlFor(origin).empty());
}

TEST(DeploymentProfileTest, ACompiledDefaultOriginIsUsedWithoutTheEnvironment) {
  const std::string origin = pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Prod, kProdOnly);
  EXPECT_EQ(origin, "https://prod.example.test");
  EXPECT_EQ(pp::core::BackendLlmBaseUrlFor(origin), "https://prod.example.test/api/llm/v1");
  EXPECT_EQ(pp::core::BackendRelayBaseUrlFor(origin), "https://prod.example.test/api/relay");
  EXPECT_EQ(pp::core::BackendMcpUrlFor(origin), "https://prod.example.test/mcp");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, "", pp::core::BackendEnv::Prod, kProdOnly),
            "https://prod.example.test")
      << "an empty variable is unset";
}

TEST(DeploymentProfileTest, BackendEnvNamesRoundTripAndUnknownIsProd) {
  for (const auto env : {pp::core::BackendEnv::Prod, pp::core::BackendEnv::Staging, pp::core::BackendEnv::Dev,
                         pp::core::BackendEnv::Custom}) {
    EXPECT_EQ(pp::core::ParseBackendEnv(pp::core::BackendEnvName(env)), env);
  }
  EXPECT_EQ(pp::core::ParseBackendEnv(""), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ParseBackendEnv("unknown"), pp::core::BackendEnv::Prod);
}

TEST(DeploymentProfileTest, PersistedQaLoadsAsStagingAndIsSavedAsStaging) {
  EXPECT_EQ(pp::core::ParseBackendEnv("qa"), pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ParseBackendEnv("staging"), pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ParseBackendEnv("dev"), pp::core::BackendEnv::Dev);
  EXPECT_STREQ(pp::core::BackendEnvName(pp::core::ParseBackendEnv("qa")), "staging");
}

TEST(DeploymentProfileTest, EachEnvironmentHasItsCompiledOriginAndCustomHasNone) {
  constexpr pp::core::CompiledOrigins kAll{.prod = "https://prod.example.test",
                                           .staging = "https://staging.example.test",
                                           .dev = "https://dev.example.test"};
  EXPECT_STREQ(pp::core::CompiledOriginFor(pp::core::BackendEnv::Prod, kAll), "https://prod.example.test");
  EXPECT_STREQ(pp::core::CompiledOriginFor(pp::core::BackendEnv::Staging, kAll), "https://staging.example.test");
  EXPECT_STREQ(pp::core::CompiledOriginFor(pp::core::BackendEnv::Dev, kAll), "https://dev.example.test");
  EXPECT_STREQ(pp::core::CompiledOriginFor(pp::core::BackendEnv::Custom, kAll), "");
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Prod, kNoOrigins));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Custom, kNoOrigins));
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kProdOnly));
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kProdOnly));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kAll));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kAll));
}

TEST(DeploymentProfileTest, ActiveBackendLatchesOnFirstCall) {
  pp::core::ResetActiveBackendForTest();
  EXPECT_FALSE(pp::core::ActiveBackendLatched());
  pp::core::LatchActiveBackend(pp::core::BackendEnv::Custom);
  pp::core::LatchActiveBackend(pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ActiveBackend(), pp::core::BackendEnv::Custom);
  pp::core::ResetActiveBackendForTest();
}

// A store build compiles prod only: a saved staging / dev (or a saved qa) runs as prod.
TEST(DeploymentProfileTest, StagingAndDevFallBackToProdWithoutTheirCompiledOrigin) {
  constexpr pp::core::CompiledOrigins kStagingOnly{.prod = "https://prod.example.test",
                                                   .staging = "https://staging.example.test"};
  constexpr pp::core::CompiledOrigins kAll{.prod = "https://prod.example.test",
                                           .staging = "https://staging.example.test",
                                           .dev = "https://dev.example.test"};
  for (const pp::core::BackendEnv env : {pp::core::BackendEnv::Staging, pp::core::BackendEnv::Dev}) {
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kProdOnly), pp::core::BackendEnv::Prod);
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kNoOrigins), pp::core::BackendEnv::Prod);
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kAll), env);
  }
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::ParseBackendEnv("qa"), kProdOnly), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kStagingOnly),
            pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Dev, kStagingOnly), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Custom, kNoOrigins), pp::core::BackendEnv::Custom);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kAll), pp::core::BackendEnv::Prod);
}

// This build's own: the latch applies the rule with its compiled origins.
TEST(DeploymentProfileTest, TheLatchUsesThisBuildsCompiledOrigins) {
  pp::core::ResetActiveBackendForTest();
  pp::core::LatchActiveBackend(pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ActiveBackend(),
            pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, pp::core::BuildCompiledOrigins()));
  pp::core::ResetActiveBackendForTest();
}

TEST(DeploymentProfileTest, StagingAndDevUseTheirOriginsAndEnvStillWins) {
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Staging, kProdAndStaging),
            "https://staging.example.test");
  EXPECT_EQ(
      pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Dev, {.dev = "https://dev.example.test"}),
      "https://dev.example.test");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Prod, kProdAndStaging),
            "https://prod.example.test");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, "https://backend.example.test", pp::core::BackendEnv::Staging,
                                           kProdAndStaging),
            "https://backend.example.test");
}

// The org relay's address carries its relay id, shipped with the build beside its origin (PP_RELAY_ID_PROD / _STAGING /
// _DEV), with its certificate at build time as the floor (config/relay-certs/<env>.cert); a developer's
// PP_ORIGIN names its own (PP_RELAY_ID) and no certificate (fetched), or none (first use, warned).
TEST(DeploymentProfileTest, TheOrgRelaysIdAndCertificateShipWithItsBackend) {
  const pp::core::CompiledOrigins compiled{.prod = "https://prod.example.test",
                                           .staging = "https://staging.example.test",
                                           .dev = "https://dev.example.test",
                                           .prod_relay_id = "relay:prod",
                                           .staging_relay_id = "relay:staging",
                                           .dev_relay_id = "relay:dev",
                                           .prod_relay_certificate = "cHJvZA==",
                                           .staging_relay_certificate = "c3RhZ2luZw==",
                                           .dev_relay_certificate = "ZGV2"};
  const auto prod = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Prod, compiled);
  EXPECT_EQ(prod.relay_id, "relay:prod");
  EXPECT_EQ(prod.certificate_b64, "cHJvZA==");
  const auto staging = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Staging, compiled);
  EXPECT_EQ(staging.relay_id, "relay:staging");
  EXPECT_EQ(staging.certificate_b64, "c3RhZ2luZw==");
  const auto dev = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Dev, compiled);
  EXPECT_EQ(dev.relay_id, "relay:dev");
  EXPECT_EQ(dev.certificate_b64, "ZGV2");
  const auto legacy = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::ParseBackendEnv("qa"), compiled);
  EXPECT_EQ(legacy.relay_id, "relay:staging") << "a saved qa is staging, and staging's relay is its own";
  EXPECT_EQ(pp::core::ResolveOrgRelayIdentity(false, "", pp::core::BackendEnv::Prod, compiled).relay_id, "relay:prod")
      << "an empty override";
  const auto other =
      pp::core::ResolveOrgRelayIdentity(false, "https://other.example.test", pp::core::BackendEnv::Dev, compiled);
  EXPECT_EQ(other.relay_id, "") << "another origin: not the build's relay";
  EXPECT_EQ(other.certificate_b64, "") << "nor its certificate";
  EXPECT_EQ(pp::core::ResolveOrgRelayIdentity(false, "https://other.example.test", pp::core::BackendEnv::Prod, compiled,
                                              "relay:other")
                .relay_id,
            "relay:other")
      << "PP_RELAY_ID names the override's relay";
  const auto demo = pp::core::ResolveOrgRelayIdentity(true, nullptr, pp::core::BackendEnv::Dev, compiled);
  EXPECT_TRUE(demo.relay_id.empty() && demo.certificate_b64.empty()) << "the UI demo app";
}

// An environment whose operator set is not made yet (staging's and prod's) has the build's default, a placeholder
// that fails closed.
TEST(DeploymentProfileTest, ThePendingPlaceholderIsNoRelayId) {
  EXPECT_TRUE(pp::core::IsPendingRelayId(pp::core::kPendingRelayId));
  EXPECT_TRUE(pp::core::IsPendingRelayId("pending"));
  EXPECT_FALSE(pp::core::IsPendingRelayId(""));
  EXPECT_FALSE(pp::core::IsPendingRelayId("relay:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"));
}

// First use of the org's relay only in a developer build or on the compiled backend (a dogfood build shipping no
// PeerId); a release build's custom backend or PP_ORIGIN never.
TEST(DeploymentProfileTest, TheOrgRelayIsTakenOnFirstUseOnlyInDeveloperBuildsOrOnTheCompiledBackend) {
  EXPECT_TRUE(pp::core::OrgRelayFirstUseAllowed(true, false)) << "a developer build's custom backend";
  EXPECT_TRUE(pp::core::OrgRelayFirstUseAllowed(false, true)) << "a dogfood build's compiled backend, warned";
  EXPECT_FALSE(pp::core::OrgRelayFirstUseAllowed(false, false)) << "a release build's custom backend: not used";
}

// A tester build (PP_TESTER_BUILD) shares the store app's data on a phone, so it never offers, runs or resolves to prod
// — whatever the compiled origins hold — and a store build is unchanged.
namespace {

constexpr pp::core::CompiledOrigins kTesterAll{.staging = "https://staging.example.test",
                                               .dev = "https://dev.example.test",
                                               .staging_relay_id = "relay:staging",
                                               .dev_relay_id = "relay:dev",
                                               .staging_relay_certificate = "c3RhZ2luZw==",
                                               .dev_relay_certificate = "ZGV2",
                                               .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kTesterDevOnly{
    .dev = "https://dev.example.test", .dev_relay_id = "relay:dev", .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kTesterNone{.kind = pp::core::BuildKind::Tester};
// A tester build's struct that names prod anyway (CMake refuses that build): still never prod.
constexpr pp::core::CompiledOrigins kTesterWithProdNamed{.prod = "https://prod.example.test",
                                                         .staging = "https://staging.example.test",
                                                         .prod_relay_id = "relay:prod",
                                                         .staging_relay_id = "relay:staging",
                                                         .prod_relay_certificate = "cHJvZA==",
                                                         .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kStoreAll{.prod = "https://prod.example.test",
                                              .staging = "https://staging.example.test",
                                              .dev = "https://dev.example.test",
                                              .prod_relay_id = "relay:prod",
                                              .staging_relay_id = "relay:staging",
                                              .dev_relay_id = "relay:dev",
                                              .prod_relay_certificate = "cHJvZA=="};

constexpr pp::core::BackendEnv kAllEnvs[] = {pp::core::BackendEnv::Prod, pp::core::BackendEnv::Staging,
                                             pp::core::BackendEnv::Dev, pp::core::BackendEnv::Custom};

} // namespace

TEST(DeploymentProfileTesterBuildTest, ProductionIsNeverAvailableNorCompiledInATesterBuild) {
  for (const pp::core::CompiledOrigins& compiled : {kTesterAll, kTesterDevOnly, kTesterNone, kTesterWithProdNamed}) {
    EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Prod, compiled));
    EXPECT_STREQ(pp::core::CompiledOriginFor(pp::core::BackendEnv::Prod, compiled), "");
    EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Custom, compiled));
  }
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kTesterAll));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kTesterAll));
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kTesterDevOnly));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Prod, kStoreAll)) << "a store build: as before";
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Prod, kNoOrigins)) << "a store build with no origin";
}

TEST(DeploymentProfileTesterBuildTest, ATesterBuildFallsBackToStagingThenDevThenCustomNeverProd) {
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterAll), pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterDevOnly), pp::core::BackendEnv::Dev);
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterNone), pp::core::BackendEnv::Custom)
      << "neither compiled: a custom backend only";
  EXPECT_EQ(pp::core::FallbackBackendIn(kStoreAll), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::FallbackBackendIn(kNoOrigins), pp::core::BackendEnv::Prod);

  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kTesterAll), pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kTesterDevOnly), pp::core::BackendEnv::Dev);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kTesterDevOnly), pp::core::BackendEnv::Dev);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kTesterNone), pp::core::BackendEnv::Custom);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kTesterNone), pp::core::BackendEnv::Custom);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kTesterWithProdNamed),
            pp::core::BackendEnv::Staging);
  for (const pp::core::BackendEnv env :
       {pp::core::BackendEnv::Staging, pp::core::BackendEnv::Dev, pp::core::BackendEnv::Custom}) {
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kTesterAll), env) << "what it can run, it runs";
  }
  for (const pp::core::CompiledOrigins& compiled : {kTesterAll, kTesterDevOnly, kTesterNone, kTesterWithProdNamed}) {
    for (const pp::core::BackendEnv env : kAllEnvs) {
      EXPECT_NE(pp::core::ResolveLatchedBackend(env, compiled), pp::core::BackendEnv::Prod);
    }
  }
  // A store build, as before: what it cannot run is prod.
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kProdOnly), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kStoreAll), pp::core::BackendEnv::Prod);
}

// Changed: a custom backend has no origin of its own to borrow — before, a tester build's custom backend took the first
// usable tester environment's origin, a store build's custom backend prod's.
TEST(DeploymentProfileTesterBuildTest, ATesterBuildsOriginIsNeverProds) {
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kTesterAll), "");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kTesterDevOnly), "");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kTesterNone), "");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Dev, kTesterAll),
            "https://dev.example.test");
  for (const pp::core::BackendEnv env : kAllEnvs) {
    EXPECT_NE(pp::core::ResolveBackendOrigin(false, nullptr, env, kTesterWithProdNamed), "https://prod.example.test");
  }
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kStoreAll), "")
      << "a store build's custom backend no longer borrows prod's origin";
}

// Changed: a custom backend takes no relay identity from a compiled environment — it names its own relay id in its
// table, or none (fails closed). Before, a store build gave it prod's and a tester build staging's.
TEST(DeploymentProfileTesterBuildTest, ATesterBuildsCustomBackendNeverGetsProdsOrgRelayIdentity) {
  const auto custom = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Custom, kTesterAll);
  EXPECT_TRUE(custom.relay_id.empty() && custom.certificate_b64.empty());
  const auto custom_dev =
      pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Custom, kTesterDevOnly);
  EXPECT_TRUE(custom_dev.relay_id.empty() && custom_dev.certificate_b64.empty());
  const auto none = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Custom, kTesterNone);
  EXPECT_TRUE(none.relay_id.empty() && none.certificate_b64.empty()) << "no tester environment: none";
  for (const pp::core::BackendEnv env : kAllEnvs) {
    const auto identity = pp::core::ResolveOrgRelayIdentity(false, nullptr, env, kTesterWithProdNamed);
    EXPECT_NE(identity.relay_id, "relay:prod");
    EXPECT_NE(identity.certificate_b64, "cHJvZA==");
  }
  EXPECT_EQ(pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Staging, kTesterAll).relay_id,
            "relay:staging");
  const auto store_custom = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Custom, kStoreAll);
  EXPECT_TRUE(store_custom.relay_id.empty() && store_custom.certificate_b64.empty())
      << "a store build's custom backend no longer inherits prod's relay id";
}

// A tester build offers and starts only on an environment it can use: compiled, and its relay id not the placeholder
// (its operator set not made yet: that relay is refused, so account setup there fails with no way out). Store builds
// ignore the relay ids here.
namespace {

constexpr pp::core::CompiledOrigins kTesterStagingPendingDevSet{.staging = "https://staging.example.test",
                                                                .dev = "https://dev.example.test",
                                                                .staging_relay_id = pp::core::kPendingRelayId,
                                                                .dev_relay_id = "relay:dev",
                                                                .dev_relay_certificate = "ZGV2",
                                                                .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kTesterBothSet{.staging = "https://staging.example.test",
                                                   .dev = "https://dev.example.test",
                                                   .staging_relay_id = "relay:staging",
                                                   .dev_relay_id = "relay:dev",
                                                   .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kTesterBothPending{.staging = "https://staging.example.test",
                                                       .dev = "https://dev.example.test",
                                                       .staging_relay_id = pp::core::kPendingRelayId,
                                                       .dev_relay_id = pp::core::kPendingRelayId,
                                                       .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kTesterStagingSetDevPending{.staging = "https://staging.example.test",
                                                                .dev = "https://dev.example.test",
                                                                .staging_relay_id = "relay:staging",
                                                                .dev_relay_id = pp::core::kPendingRelayId,
                                                                .kind = pp::core::BuildKind::Tester};
constexpr pp::core::CompiledOrigins kStoreAllPending{.prod = "https://prod.example.test",
                                                     .staging = "https://staging.example.test",
                                                     .dev = "https://dev.example.test",
                                                     .prod_relay_id = pp::core::kPendingRelayId,
                                                     .staging_relay_id = pp::core::kPendingRelayId,
                                                     .dev_relay_id = pp::core::kPendingRelayId};

} // namespace

TEST(DeploymentProfileUsableEnvTest, AFreshTesterBuildStartsOnTheFirstUsableEnvironment) {
  // A fresh install runs the fallback (Config::DefaultAppConfigFor, the latch before any config).
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterStagingPendingDevSet), pp::core::BackendEnv::Dev)
      << "staging pending: dev";
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterBothSet), pp::core::BackendEnv::Staging) << "both set: staging first";
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterStagingSetDevPending), pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::FallbackBackendIn(kTesterBothPending), pp::core::BackendEnv::Custom)
      << "none usable: custom only";
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kTesterBothPending), "")
      << "custom only: no compiled origin for the org's services";
  const auto none = pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Custom, kTesterBothPending);
  EXPECT_TRUE(none.relay_id.empty() && none.certificate_b64.empty());
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Prod, kTesterStagingPendingDevSet),
            pp::core::BackendEnv::Dev)
      << "a store build's saved prod, read by a tester build";
}

TEST(DeploymentProfileUsableEnvTest, ASavedChoiceATesterBuildCannotUseRunsTheFirstUsableOne) {
  // The user's half-done Staging setup: the saved choice stays (Config: unavailable_env), the run is Dev's.
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kTesterStagingPendingDevSet),
            pp::core::BackendEnv::Dev);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Dev, kTesterStagingPendingDevSet),
            pp::core::BackendEnv::Dev);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Dev, kTesterStagingSetDevPending),
            pp::core::BackendEnv::Staging);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Staging, kTesterBothPending),
            pp::core::BackendEnv::Custom);
  EXPECT_EQ(pp::core::ResolveLatchedBackend(pp::core::BackendEnv::Custom, kTesterStagingPendingDevSet),
            pp::core::BackendEnv::Custom);
  for (const pp::core::BackendEnv env : {pp::core::BackendEnv::Staging, pp::core::BackendEnv::Dev}) {
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kTesterBothSet), env) << "both usable: what is saved runs";
  }
}

TEST(DeploymentProfileUsableEnvTest, ATesterBuildListsOnlyTheEnvironmentsItCanUse) {
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kTesterStagingPendingDevSet));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kTesterStagingPendingDevSet));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kTesterBothSet));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kTesterBothSet));
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Staging, kTesterBothPending));
  EXPECT_FALSE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kTesterBothPending));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Custom, kTesterBothPending));
  EXPECT_TRUE(pp::core::BackendAvailableIn(pp::core::BackendEnv::Dev, kTesterDevOnly)) << "a named relay id: usable";
}

TEST(DeploymentProfileUsableEnvTest, ATesterBuildTakesNoOriginOrRelayOfAnEnvironmentItCannotUse) {
  // Whatever backend is passed — the latched one is always usable — none of these takes staging's pending relay.
  for (const pp::core::BackendEnv env : kAllEnvs) {
    if (env == pp::core::BackendEnv::Custom) {
      continue; // a custom backend takes no compiled environment at all
    }
    EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, env, kTesterStagingPendingDevSet),
              "https://dev.example.test")
        << pp::core::BackendEnvName(env);
    const auto identity = pp::core::ResolveOrgRelayIdentity(false, nullptr, env, kTesterStagingPendingDevSet);
    EXPECT_EQ(identity.relay_id, "relay:dev") << pp::core::BackendEnvName(env);
    EXPECT_EQ(identity.certificate_b64, "ZGV2");
  }
}

TEST(DeploymentProfileUsableEnvTest, AStoreBuildIsUnchangedWithPendingRelayIds) {
  for (const pp::core::BackendEnv env : kAllEnvs) {
    EXPECT_TRUE(pp::core::BackendAvailableIn(env, kStoreAllPending)) << pp::core::BackendEnvName(env);
    EXPECT_EQ(pp::core::ResolveLatchedBackend(env, kStoreAllPending), env);
  }
  EXPECT_EQ(pp::core::FallbackBackendIn(kStoreAllPending), pp::core::BackendEnv::Prod);
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Staging, kStoreAllPending),
            "https://staging.example.test");
  EXPECT_EQ(pp::core::ResolveBackendOrigin(false, nullptr, pp::core::BackendEnv::Custom, kStoreAllPending), "")
      << "a custom backend has no origin of its own";
  EXPECT_EQ(pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Staging, kStoreAllPending).relay_id,
            pp::core::kPendingRelayId)
      << "a store build's pending relay fails closed where it is used, as before";
  EXPECT_EQ(pp::core::ResolveOrgRelayIdentity(false, nullptr, pp::core::BackendEnv::Prod, kStoreAllPending).relay_id,
            pp::core::kPendingRelayId);
}

// This build's own facts follow its kind (the ctest run with -DPP_TESTER_BUILD=ON checks the tester side).
TEST(DeploymentProfileTesterBuildTest, ThisBuildsCompiledOriginsCarryItsKind) {
  const pp::core::CompiledOrigins compiled = pp::core::BuildCompiledOrigins();
  EXPECT_EQ(compiled.kind, pp::core::ThisBuildKind());
  EXPECT_EQ(pp::core::IsTesterBuild(), pp::core::ThisBuildKind() == pp::core::BuildKind::Tester);
  EXPECT_EQ(pp::core::BackendAvailable(pp::core::BackendEnv::Prod), !pp::core::IsTesterBuild());
  pp::core::ResetActiveBackendForTest();
  if (pp::core::IsTesterBuild()) {
    EXPECT_STREQ(pp::core::CompiledDefaultOrigin(), "") << "CMake refuses a prod origin in a tester build";
    EXPECT_STREQ(pp::core::CompiledDefaultRelayCertificate(), "");
    EXPECT_FALSE(pp::core::CompiledDefaultRelayId()[0] == 'r') << "no prod relay id: pending or none";
    EXPECT_NE(pp::core::ActiveBackend(), pp::core::BackendEnv::Prod) << "not even before the latch";
    pp::core::LatchActiveBackend(pp::core::BackendEnv::Prod);
    EXPECT_NE(pp::core::ActiveBackend(), pp::core::BackendEnv::Prod);
  } else {
    EXPECT_EQ(pp::core::ActiveBackend(), pp::core::BackendEnv::Prod);
  }
  pp::core::ResetActiveBackendForTest();
}
