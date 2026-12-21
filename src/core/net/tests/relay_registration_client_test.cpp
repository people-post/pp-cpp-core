// Registering over a transport (RelayRegistrationClient): each step its op (pp-specs contracts/relay/AMP.md) with its
// HTTPS body, and the answers read the same on both bindings; HttpRegistrationClient is it on HTTPS.

#include "core/net/internal/RelayRegistrationClient.h"

#include "core/net/HttpRelayTransport.h"
#include "core/net/OrgBackendClientsImpl.h"
#include "core/net/OurRelaysStore.h"

#include "common/ValueJson.h"
#include "core/error/AppError.h"
#include "core/sockets/testing/ScriptedHttpServer.h"

#include <gtest/gtest.h>

#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pp::core {
namespace {

class ScriptedTransport : public IRelayTransport {
public:
  struct Sent {
    std::string op;
    Object body;
  };
  Roe<RelayAnswer> Call(const std::string_view op, const Object& body) override {
    sent.push_back({std::string(op), body});
    if (answers.empty()) {
      return RelayAnswer{.status = 200, .body = "{}"};
    }
    auto next = answers.front();
    answers.pop_front();
    return next;
  }
  std::vector<Sent> sent;
  std::deque<Roe<RelayAnswer>> answers;
};

class NotingAudience : public IRelayAudience {
public:
  Roe<std::string> PeerId() override { return std::string("QmRelay"); }
  void Refused(const std::string& code) override { refused.push_back(code); }
  std::vector<std::string> refused;
};

SignedRelayCommand Signed() {
  return SignedRelayCommand{.sign_version = 4, .audience = "QmRelay", .timestamp = 1, .ext = {}, .signature = "sig"};
}

class RelayRegistrationClientTest : public ::testing::Test {
protected:
  void SetUp() override { client_.SetAudience(audience_); }
  std::shared_ptr<ScriptedTransport> transport_ = std::make_shared<ScriptedTransport>();
  std::shared_ptr<NotingAudience> audience_ = std::make_shared<NotingAudience>();
  RelayRegistrationClient client_{transport_};
};

TEST_F(RelayRegistrationClientTest, EachStepGoesAsItsOpWithItsBody) {
  transport_->answers.push_back(RelayAnswer{.status = 200, .body = R"({"challenge":"c1","expires_at":"t"})"});
  const auto started = client_.StartRegistration("pk", "Ann", "kem", "QmMe", {"/ip4/1.2.3.4/tcp/1"});
  ASSERT_TRUE(started) << started.error().message;
  EXPECT_EQ(started->challenge, "c1");

  transport_->answers.push_back(
      RelayAnswer{.status = 200, .body = R"({"account_id":"account:a","registration_id":"r1","expires_at":"e"})"});
  const auto finished = client_.FinishRegistration("c1", "pk", "Ann", Signed(), "kem", "binding");
  ASSERT_TRUE(finished) << finished.error().message;
  EXPECT_EQ(finished->registration_id, "r1");
  EXPECT_EQ(finished->account_id, "account:a");

  ASSERT_TRUE(client_.UpdateNickname("Bea", Signed(), "account:a"));
  ASSERT_TRUE(client_.RevokeRegistration("account:a", "r1", Signed()));

  ASSERT_EQ(transport_->sent.size(), 4u);
  EXPECT_EQ(transport_->sent[0].op, "register_start");
  EXPECT_EQ(transport_->sent[0].body.getString("kem_public_key_b64").value_or(""), "kem");
  EXPECT_NE(transport_->sent[0].body.getArray("multiaddrs"), nullptr);
  EXPECT_EQ(transport_->sent[1].op, "register");
  EXPECT_EQ(transport_->sent[1].body.getString("challenge").value_or(""), "c1");
  EXPECT_EQ(transport_->sent[1].body.getString("kem_binding_b64").value_or(""), "binding");
  EXPECT_EQ(transport_->sent[1].body.getString("signature").value_or(""), "sig");
  EXPECT_EQ(transport_->sent[2].op, "profile");
  EXPECT_EQ(transport_->sent[3].op, "revoke");
  EXPECT_EQ(transport_->sent[3].body.getString("registration_id").value_or(""), "r1");
}

// A priced relay refuses an account with no paid time there with 402 payment_required, at either step: the page says
// "pay" (`payment`), not "unreachable"; any other 4xx stays refused, and no answer stays unreachable.
TEST_F(RelayRegistrationClientTest, APricedRelayAsksForPaymentAtEitherStep) {
  const std::string pay = R"({"error":"pay first","code":"payment_required"})";
  transport_->answers.push_back(RelayAnswer{.status = 402, .body = pay});
  const auto started = client_.StartRegistration("pk", "Ann", "kem", "QmMe", {});
  ASSERT_FALSE(started);
  EXPECT_EQ(RelayRegistrationFailureCode(started.error()), kRegistrationPayment);

  transport_->answers.push_back(RelayAnswer{.status = 402, .body = pay});
  const auto finished = client_.FinishRegistration("c1", "pk", "Ann", Signed(), "kem", "binding");
  ASSERT_FALSE(finished);
  EXPECT_EQ(RelayRegistrationFailureCode(finished.error()), kRegistrationPayment);

  for (const RelayAnswer& other : {RelayAnswer{.status = 402, .body = R"({"error":"x","code":"something_else"})"},
                                   RelayAnswer{.status = 403, .body = pay}, RelayAnswer{.status = 400, .body = "{}"}}) {
    transport_->answers.push_back(other);
    const auto refused = client_.FinishRegistration("c1", "pk", "Ann", Signed(), "kem", "binding");
    ASSERT_FALSE(refused);
    EXPECT_EQ(RelayRegistrationFailureCode(refused.error()), kRegistrationRefused) << other.status << " " << other.body;
  }

  transport_->answers.push_back(AppError::Network(Err::Network::Unreachable, "no answer"));
  const auto unreachable = client_.StartRegistration("pk", "Ann", "kem", "QmMe", {});
  ASSERT_FALSE(unreachable);
  EXPECT_EQ(RelayRegistrationFailureCode(unreachable.error()), kRegistrationUnreachable);
}

// A node relay that holds no registration of ours and took no usable invite answers 403 invite_required, at either step
// (NODE_RELAY_RECORDS.md § Membership): typed, `invite` for the page, and permanent until a new invite arrives.
TEST_F(RelayRegistrationClientTest, ANodeRelayWithoutAUsableInviteSaysSoAtEitherStep) {
  const std::string invite = R"({"error":"no invite","code":"invite_required"})";
  transport_->answers.push_back(RelayAnswer{.status = 403, .body = invite});
  const auto started = client_.StartRegistration("pk", "Ann", "kem", "QmMe", {});
  ASSERT_FALSE(started);
  EXPECT_TRUE(IsInviteRequired(started.error()));
  EXPECT_EQ(RelayRegistrationFailureCode(started.error()), kRegistrationInvite);
  EXPECT_TRUE(IsPermanentRelayRefusal(started.error()));

  transport_->answers.push_back(RelayAnswer{.status = 403, .body = invite});
  const auto finished = client_.FinishRegistration("c1", "pk", "Ann", Signed(), "kem", "binding");
  ASSERT_FALSE(finished);
  EXPECT_TRUE(IsInviteRequired(finished.error()));
  EXPECT_EQ(RelayRegistrationFailureCode(finished.error()), kRegistrationInvite);

  transport_->answers.push_back(RelayAnswer{.status = 400, .body = invite});
  const auto other = client_.FinishRegistration("c1", "pk", "Ann", Signed(), "kem", "binding");
  ASSERT_FALSE(other);
  EXPECT_FALSE(IsInviteRequired(other.error())) << "the code goes with its status";
}

// A PeerId's written form (`Qm` and 44 base58 characters) made of one letter.
std::string Peer(const char letter) {
  return "Qm" + std::string(44, letter);
}

// A publishing node sends both lists every time, `[]` included, so the directory clears what the node no longer has;
// its relays go as a reader keeps them (PeerIds only, not itself, no repeats, at most four).
TEST_F(RelayRegistrationClientTest, ANodeSendsItsAddressesAndRelaysEvenWhenEmpty) {
  const std::string me = Peer('M');
  RegistrationPublishOpts publish;
  publish.entity_kind = "mesh_node";
  publish.relays = {Peer('A'), "not a peer", me, Peer('A'), Peer('B'), Peer('C'), Peer('D'), Peer('E')};
  transport_->answers.push_back(RelayAnswer{.status = 200, .body = R"({"challenge":"c1"})"});
  ASSERT_TRUE(client_.StartRegistration("pk", "Node", "kem", me, {}, publish));
  transport_->answers.push_back(RelayAnswer{.status = 200, .body = R"({"account_id":"account:n"})"});
  publish.relays = std::vector<std::string>{};
  ASSERT_TRUE(client_.FinishRegistration("c1", "pk", "Node", Signed(), "kem", "binding", me, {}, publish));

  ASSERT_EQ(transport_->sent.size(), 2u);
  const auto strings = [](const Array* array) {
    std::vector<std::string> out;
    for (const Value& item : array->elements) {
      out.push_back(asString(item).value_or(""));
    }
    return out;
  };
  for (const auto& sent : transport_->sent) {
    const Array* multiaddrs = sent.body.getArray("multiaddrs");
    ASSERT_NE(multiaddrs, nullptr) << sent.op << ": no addresses is said, not left out";
    EXPECT_TRUE(multiaddrs->elements.empty());
    ASSERT_NE(sent.body.getArray("relays"), nullptr) << sent.op;
  }
  EXPECT_EQ(strings(transport_->sent[0].body.getArray("relays")),
            (std::vector<std::string>{Peer('A'), Peer('B'), Peer('C'), Peer('D')}));
  EXPECT_TRUE(transport_->sent[1].body.getArray("relays")->elements.empty()) << "no relays now: `[]` clears them";
}

// Without relays the body is today's, byte for byte: a person's registration leaves out an empty address list and
// names no relays.
TEST_F(RelayRegistrationClientTest, WithoutRelaysTheBodyIsUnchanged) {
  transport_->answers.push_back(RelayAnswer{.status = 200, .body = R"({"challenge":"c1"})"});
  ASSERT_TRUE(client_.StartRegistration("pk", "Ann", "kem", "QmMe", {}));
  transport_->answers.push_back(RelayAnswer{.status = 200, .body = R"({"challenge":"c2"})"});
  ASSERT_TRUE(client_.StartRegistration("pk", "Ann", "kem", "QmMe", {"/ip4/1.2.3.4/tcp/1"}));
  ASSERT_EQ(transport_->sent.size(), 2u);
  EXPECT_EQ(DumpJson(transport_->sent[0].body),
            R"({"public_key":"pk","nickname":"Ann","kem_public_key_b64":"kem","peer_id":"QmMe"})");
  EXPECT_EQ(DumpJson(transport_->sent[1].body),
            R"({"public_key":"pk","nickname":"Ann","kem_public_key_b64":"kem","peer_id":"QmMe",)"
            R"("multiaddrs":["/ip4/1.2.3.4/tcp/1"]})");
}

TEST_F(RelayRegistrationClientTest, RefusalsAreReadAsOverHttps) {
  transport_->answers.push_back(RelayAnswer{.status = 400, .body = R"({"error":"x"})"});
  const auto start = client_.StartRegistration("pk", "Ann", "kem");
  ASSERT_FALSE(start);
  EXPECT_EQ(static_cast<Err::Network>(start.error().code), Err::Network::HttpRejected);

  transport_->answers.push_back(RelayAnswer{.status = 401, .body = R"({"error":"x","code":"wrong_audience"})"});
  ASSERT_FALSE(client_.FinishRegistration("c", "pk", "Ann", Signed(), "kem"));
  EXPECT_EQ(audience_->refused, std::vector<std::string>{"wrong_audience"}) << "the pin is checked again";

  transport_->answers.push_back(RelayAnswer{.status = 409, .body = R"({"error":"x","code":"registration_mismatch"})"});
  const auto revoke = client_.RevokeRegistration("account:a", "r1", Signed());
  ASSERT_FALSE(revoke);
  EXPECT_EQ(static_cast<Err::Auth>(revoke.error().code), Err::Auth::ScopeMismatch);

  transport_->answers.push_back(Error("unreachable"));
  const auto none = client_.StartRegistration("pk", "Ann", "kem");
  ASSERT_FALSE(none);
  EXPECT_EQ(none.error().message, "unreachable");
  EXPECT_FALSE(client_.StartRegistration("pk", "Ann", "")) << "a KEM key is required";
}

TEST(HttpRegistrationClientTest, ItPostsEachStepToItsPathAndKeepsItsUnconfiguredErrors) {
  test::ScriptedHttpServer server;
  std::mutex mu;
  std::vector<std::string> targets;
  server.SetHandler([&](const test::ScriptedHttpServer::Request& request) {
    std::lock_guard lock(mu);
    targets.push_back(request.target);
    return test::ScriptedHttpServer::Reply{.status = 200, .headers = {}, .body = R"({"challenge":"c1"})"};
  });
  HttpRegistrationClient client(server.Origin() + "/api/relay");
  client.SetAudience(std::make_shared<NotingAudience>());
  ASSERT_TRUE(client.StartRegistration("pk", "Ann", "kem"));
  ASSERT_TRUE(client.FinishRegistration("c1", "pk", "Ann", Signed(), "kem"));
  ASSERT_TRUE(client.UpdateNickname("Bea", Signed(), "account:a"));
  ASSERT_TRUE(client.RevokeRegistration("account:a", "r1", Signed()));
  {
    std::lock_guard lock(mu);
    EXPECT_EQ(targets, (std::vector<std::string>{"/api/relay/v1/register/start", "/api/relay/v1/register/finish",
                                                 "/api/relay/v1/profile/nickname", "/api/relay/v1/register/revoke"}));
  }
  HttpRegistrationClient unconfigured("");
  const auto refused = unconfigured.StartRegistration("pk", "Ann", "kem");
  ASSERT_FALSE(refused);
  EXPECT_EQ(refused.error().message, "Registration base_url not configured");
}

} // namespace
} // namespace pp::core

namespace pp::core {
namespace {

TEST(HttpRelayTransportTest, NoRelayAndAnOpWithoutAPathAreRefusedBeforeAnyRequest) {
  auto none = HttpRelayTransport("").Call(relay_op::kSend, Object{});
  ASSERT_FALSE(none);
  EXPECT_EQ(AppError::CategoryOf(none.error()), ErrorCategory::Config);
  EXPECT_FALSE(HttpRelayTransport("https://relay.example.test").Call("watch", Object{})) << "watch is Amp's only";
}

} // namespace
} // namespace pp::core
