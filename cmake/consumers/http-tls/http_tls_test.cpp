// pp::http with TLS: an HTTPS server on 127.0.0.1 with a certificate and key made here and handed over as PEM in
// memory (as a host hands over its operator's), pp::http's client that checks the server against that certificate
// alone, a client that trusts another one and is refused, and the certificate swapped while the server runs. Then an
// HTTPS server with the fork's limits (ServerConfig): a raw TLS client sends headers and a body over the byte budget
// and a request that never completes, and gets 431, 413 and 408.

#include "client.h"
#include "server.h"
#include "ssl.h"

#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/ec_key.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <cstdio>
#include <optional>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using RawSocket = SOCKET;
const RawSocket kNoSocket = INVALID_SOCKET;
void CloseRaw(RawSocket s) {
  closesocket(s);
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using RawSocket = int;
const RawSocket kNoSocket = -1;
void CloseRaw(RawSocket s) {
  close(s);
}
#endif

namespace {

int failures = 0;

void Check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++failures;
  }
}

struct Pem {
  std::string cert;
  std::string key;
};

std::string BioText(BIO* bio) {
  const uint8_t* data = nullptr;
  size_t length = 0;
  BIO_mem_contents(bio, &data, &length);
  return {reinterpret_cast<const char*>(data), length};
}

bool AddExtension(X509* cert, int nid, const char* value) {
  X509V3_CTX ctx;
  X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
  X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, &ctx, nid, value);
  if (ext == nullptr) {
    return false;
  }
  const bool added = X509_add_ext(cert, ext, -1) == 1;
  X509_EXTENSION_free(ext);
  return added;
}

/** A self-signed P-256 certificate for 127.0.0.1, valid from an hour ago for a day, as PEM. */
std::optional<Pem> MakeSelfSigned(const char* common_name) {
  EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  EVP_PKEY* key = EVP_PKEY_new();
  X509* cert = X509_new();
  std::optional<Pem> out;
  if (ec != nullptr && key != nullptr && cert != nullptr && EC_KEY_generate_key(ec) == 1 &&
      EVP_PKEY_assign_EC_KEY(key, ec) == 1) {
    ec = nullptr; // owned by key now
    X509_NAME* name = X509_get_subject_name(cert);
    const bool built =
        X509_set_version(cert, X509_VERSION_3) == 1 && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600) != nullptr &&
        X509_gmtime_adj(X509_getm_notAfter(cert), 24 * 3600) != nullptr && X509_set_pubkey(cert, key) == 1 &&
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const uint8_t*>(common_name), -1, -1,
                                   0) == 1 &&
        X509_set_issuer_name(cert, name) == 1 && AddExtension(cert, NID_basic_constraints, "critical,CA:TRUE") &&
        AddExtension(cert, NID_key_usage, "critical,digitalSignature,keyCertSign") &&
        AddExtension(cert, NID_subject_alt_name, "IP:127.0.0.1") && X509_sign(cert, key, EVP_sha256()) > 0;
    BIO* cert_bio = BIO_new(BIO_s_mem());
    BIO* key_bio = BIO_new(BIO_s_mem());
    if (built && cert_bio != nullptr && key_bio != nullptr && PEM_write_bio_X509(cert_bio, cert) == 1 &&
        PEM_write_bio_PrivateKey(key_bio, key, nullptr, nullptr, 0, nullptr, nullptr) == 1) {
      out = Pem{BioText(cert_bio), BioText(key_bio)};
    }
    BIO_free(cert_bio);
    BIO_free(key_bio);
  }
  EC_KEY_free(ec);
  EVP_PKEY_free(key);
  X509_free(cert);
  return out;
}

/** GET /ping from a client that trusts `ca` alone and checks the server's name, as a host's own client would. */
httplib::Result PingTrustingOnly(int port, const std::string& ca) {
  httplib::SSLClient client("127.0.0.1", port);
  client.load_ca_cert_store(ca.data(), ca.size());
  client.enable_server_certificate_verification(true);
  client.enable_server_hostname_verification(true);
  client.set_connection_timeout(5, 0);
  client.set_read_timeout(5, 0);
  return client.Get("/ping");
}

bool IsPong(const httplib::Result& result) {
  return result && result->status == 200 && result->body == "pong";
}

using Clock = std::chrono::steady_clock;

RawSocket ConnectRaw(int port) {
  RawSocket s = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<unsigned short>(port));
  inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    CloseRaw(s);
    return kNoSocket;
  }
#ifdef _WIN32
  DWORD timeout_ms = 3000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
#else
  timeval timeout{3, 0};
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
  return s;
}

/**
 * A TLS client that writes what it is told, when it is told: the misbehaving client a limit is for. It checks no
 * certificate (the round trip above does); reads stop at the server's close, an error or 3 s.
 */
class RawTls {
public:
  explicit RawTls(int port) : ctx_(SSL_CTX_new(TLS_method())), socket_(ConnectRaw(port)) {
    if (ctx_ == nullptr || socket_ == kNoSocket) {
      return;
    }
    ssl_ = SSL_new(ctx_);
    if (ssl_ == nullptr || SSL_set_fd(ssl_, static_cast<int>(socket_)) != 1 || SSL_connect(ssl_) != 1) {
      SSL_free(ssl_);
      ssl_ = nullptr;
    }
  }
  ~RawTls() {
    SSL_free(ssl_);
    SSL_CTX_free(ctx_);
    if (socket_ != kNoSocket) {
      CloseRaw(socket_);
    }
  }
  RawTls(const RawTls&) = delete;
  RawTls& operator=(const RawTls&) = delete;

  bool Connected() const { return ssl_ != nullptr; }
  bool Send(const std::string& data) {
    return ssl_ != nullptr &&
           SSL_write(ssl_, data.data(), static_cast<int>(data.size())) == static_cast<int>(data.size());
  }
  /** Everything the server sends until it closes the connection. */
  std::string ReadToClose() {
    std::string out;
    char buf[1024];
    while (ssl_ != nullptr) {
      const int n = SSL_read(ssl_, buf, sizeof(buf));
      if (n <= 0) {
        break;
      }
      out.append(buf, static_cast<size_t>(n));
    }
    return out;
  }

private:
  SSL_CTX* ctx_ = nullptr;
  RawSocket socket_ = kNoSocket;
  SSL* ssl_ = nullptr;
};

bool StartsWithStatus(const std::string& response, int status) {
  return response.rfind("HTTP/1.1 " + std::to_string(status), 0) == 0;
}

/** The fork's limits over TLS: the byte budget (431, 413) and the request deadline (408), on an SSLServer's config. */
void TestLimitsOverTls(const Pem& pem) {
  httplib::ServerConfig config;
  config.limits.request_max = 1024;
  config.timeouts.server_request_msec = 300;
  httplib::SSLServer server(httplib::SSLServer::PemMemory{.cert_pem = pem.cert.data(),
                                                          .cert_pem_len = pem.cert.size(),
                                                          .key_pem = pem.key.data(),
                                                          .key_pem_len = pem.key.size(),
                                                          .client_ca_pem = nullptr,
                                                          .client_ca_pem_len = 0,
                                                          .private_key_password = nullptr},
                            config);
  Check(server.is_valid(), "limits: the server takes its config beside its certificate");
  server.Post("/echo",
              [](const httplib::Request& req, httplib::Response& res) { res.set_content(req.body, "text/plain"); });
  const int port = server.bind_to_any_port("127.0.0.1");
  Check(port > 0, "limits: bind_to_any_port");
  std::thread listener([&server] { server.listen_after_bind(); });
  server.wait_until_ready();

  {
    RawTls client(port);
    Check(client.Connected(), "limits: a TLS connection");
    std::string request = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\n";
    for (int i = 0; i < 20; ++i) {
      request += "X-Pad-" + std::to_string(i) + ": " + std::string(100, 'p') + "\r\n";
    }
    client.Send(request + "Content-Length: 0\r\n\r\n");
    Check(StartsWithStatus(client.ReadToClose(), 431), "limits: headers over request_max over TLS are answered 431");
  }
  {
    RawTls client(port);
    client.Send("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2000\r\n\r\n");
    Check(StartsWithStatus(client.ReadToClose(), 413), "limits: a body over request_max over TLS is answered 413");
  }
  {
    RawTls client(port);
    const auto start = Clock::now();
    client.Send("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    // Two header lines 100 ms apart, then nothing: the request never completes. Only the deadline (300 ms) closes it;
    // the read timeout is 5 s. Nothing is written past the deadline (a write after the server's close could reset the
    // connection and drop the answer).
    client.Send("X-Slow: 1\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    client.Send("X-Slow: 2\r\n");
    const std::string answer = client.ReadToClose();
    const auto elapsed = Clock::now() - start;
    Check(StartsWithStatus(answer, 408), "limits: a request over TLS that misses the deadline is answered 408");
    Check(elapsed < std::chrono::milliseconds(2000), "limits: and closed soon after it, not at the read timeout");
  }
  {
    httplib::SSLClient client("127.0.0.1", port);
    client.enable_server_certificate_verification(false);
    const auto ok = client.Post("/echo", std::string(200, 'b'), "text/plain");
    Check(ok && ok->status == 200 && ok->body.size() == 200, "limits: a request within them succeeds over TLS");
  }

  server.stop();
  listener.join();
}

} // namespace

int main() {
  const std::optional<Pem> first = MakeSelfSigned("pp-core-http-tls first");
  const std::optional<Pem> second = MakeSelfSigned("pp-core-http-tls second");
  if (!first || !second) {
    std::fprintf(stderr, "FAIL: making the test certificates\n");
    return 1;
  }

  httplib::SSLServer server(httplib::SSLServer::PemMemory{.cert_pem = first->cert.data(),
                                                          .cert_pem_len = first->cert.size(),
                                                          .key_pem = first->key.data(),
                                                          .key_pem_len = first->key.size(),
                                                          .client_ca_pem = nullptr,
                                                          .client_ca_pem_len = 0,
                                                          .private_key_password = nullptr});
  if (!server.is_valid()) {
    std::fprintf(stderr, "FAIL: the server takes its certificate and key as PEM in memory\n");
    return 1;
  }
  server.Get("/ping", [](const httplib::Request&, httplib::Response& res) { res.set_content("pong", "text/plain"); });
  server.Post("/echo", [](const httplib::Request& req, httplib::Response& res) {
    res.set_content(req.body, "application/json");
  });
  const int port = server.bind_to_any_port("127.0.0.1");
  if (port <= 0) {
    std::fprintf(stderr, "FAIL: bind_to_any_port\n");
    return 1;
  }
  std::thread listener([&server] { server.listen_after_bind(); });
  server.wait_until_ready();

  {
    httplib::SSLClient client("127.0.0.1", port);
    client.load_ca_cert_store(first->cert.data(), first->cert.size());
    client.enable_server_certificate_verification(true);
    client.enable_server_hostname_verification(true);
    const auto pong = client.Get("/ping");
    Check(IsPong(pong), "GET over HTTPS, the server checked");
    const auto echo = client.Post("/echo", "{\"n\":1}", "application/json");
    Check(echo && echo->status == 200 && echo->body == "{\"n\":1}", "POST over HTTPS");
  }
  Check(!PingTrustingOnly(port, second->cert), "a client that trusts another certificate is refused");
  {
    httplib::Client plain("127.0.0.1", port);
    plain.set_connection_timeout(5, 0);
    plain.set_read_timeout(5, 0);
    const auto answer = plain.Get("/ping");
    Check(!answer || answer->status != 200, "plain HTTP to the HTTPS port gets no answer");
  }

  // The operator's certificate renewed: new connections get the new one.
  Check(server.update_certs_pem(second->cert.c_str(), second->key.c_str()), "update_certs_pem");
  Check(IsPong(PingTrustingOnly(port, second->cert)), "after the swap, the new certificate is served");
  Check(!PingTrustingOnly(port, first->cert), "after the swap, the old certificate is not");

  server.stop();
  listener.join();
  Check(!server.is_running(), "stop");

  TestLimitsOverTls(*first);
  if (failures == 0) {
    std::printf("http with TLS: round trip, refusal, swap, stop, and 431, 413 and 408 over TLS on port %d: ok\n", port);
  }
  return failures == 0 ? 0 : 1;
}
