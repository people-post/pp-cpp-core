#include "core/people/ContactsStore.h"
#include "core/people/tests/TestAccount.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace pp::core {
namespace {

// contacts.json as a profile holds it (schema 3), frozen: step 1 of DG008 moves the codecs that write it, and a
// stored file must load and save byte for byte across that move and every later one.
const char kContactsFile[] = R"file({
  "schema_version": 3,
  "contacts": [
    {
      "id": "c-full",
      "local": {
        "display_name": "Alice (work)",
        "trust": "friendly"
      },
      "remote": {
        "nickname": "alice",
        "ids": [
          {
            "kind": "account",
            "value": "account:alice",
            "primary": true
          },
          {
            "kind": "peer_id",
            "value": "12D3KooWAlice",
            "primary": false
          }
        ],
        "endpoints": [
          {
            "peer_id": "12D3KooWAlice",
            "multiaddrs": [
              "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAlice"
            ],
            "updated_at": 1761235200,
            "relays": [
              "QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
            ]
          }
        ],
        "multiaddrs": [
          "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAlice"
        ],
        "fetched_at": 1761235200123,
        "icon": {
          "blob_id": "blob-alice",
          "kind": "image/png"
        },
        "locator_relay": {
          "origin": "https://relay.example",
          "relay_id": "relay:ERERERERERERERERERERERERERERERERERERERERERE"
        }
      },
      "overrides": {}
    },
    {
      "id": "c-empty",
      "local": {
        "display_name": "",
        "trust": "unknown"
      },
      "remote": {
        "nickname": "",
        "ids": [],
        "endpoints": [],
        "multiaddrs": []
      },
      "overrides": {}
    }
  ]
})file";

std::string ReadFile(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

/** The contacts a profile keeps: one with every field the file holds, one as added from a QR code with nothing yet. */
std::vector<Contact> TwoContacts() {
  Contact full;
  full.id = "c-full";
  full.local.display_name = "Alice (work)";
  full.local.trust = TrustLevel::Friendly;
  full.remote.nickname = "alice";
  full.remote.ids = {{mesh::ContactIdKind::Account, "account:alice", true},
                     {mesh::ContactIdKind::PeerId, "12D3KooWAlice", false}};
  full.remote.endpoints = {{"12D3KooWAlice",
                            {"/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAlice"},
                            1761235200,
                            {"QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"}}};
  full.remote.multiaddrs = {"/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWAlice"};
  full.remote.fetched_at = 1761235200123;
  full.remote.icon = mesh::ProfileIconRef{"", "blob-alice", "image/png"};
  full.remote.locator_relay = "https://relay.example";
  full.remote.locator_relay_id = test::RelayIdOf(0x11);

  Contact empty;
  empty.id = "c-empty";
  return {full, empty};
}

class ContactsFileBytesTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_contacts_file_bytes_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
  }
  void TearDown() override { std::filesystem::remove_all(dir_); }

  std::filesystem::path dir_;
};

TEST_F(ContactsFileBytesTest, AStoredFileLoadsAndSavesByteForByte) {
  {
    std::ofstream out(dir_ / "contacts.json", std::ios::binary);
    out << kContactsFile;
  }
  ContactsStore store(dir_.string());
  auto contacts = store.List();
  ASSERT_TRUE(contacts) << contacts.error().message;
  ASSERT_EQ(contacts->size(), 2u);
  ASSERT_TRUE(store.Upsert(contacts->front())); // written again as read
  store.Flush();
  EXPECT_EQ(ReadFile(dir_ / "contacts.json"), kContactsFile);
}

TEST_F(ContactsFileBytesTest, TheContactsAreWrittenAsTheFileHoldsThem) {
  ContactsStore store(dir_.string());
  for (const Contact& contact : TwoContacts()) {
    ASSERT_TRUE(store.Upsert(contact));
  }
  store.Flush();
  EXPECT_EQ(ReadFile(dir_ / "contacts.json"), kContactsFile);
}

} // namespace
} // namespace pp::core
