//
//  internal.h
//
//  pp's fork: what core.cc, ssl.cc and ws.cc share and no user includes. Upstream's single header saw every
//  function from everywhere; split into files, each one used across them is declared here once, and a template used
//  across them is defined here. Without it the TLS build (CPPHTTPLIB_OPENSSL_SUPPORT) does not compile.
//

#ifndef CPPHTTPLIB_INTERNAL_H
#define CPPHTTPLIB_INTERNAL_H

#include "httplib.h"

#include <atomic>
#include <cassert>
#include <map>
#include <string>
#include <utility>

namespace httplib {

namespace detail {

// core.cc
ssize_t select_read(socket_t sock, time_t sec, time_t usec);
ssize_t select_write(socket_t sock, time_t sec, time_t usec);
bool is_socket_alive(socket_t sock);
void set_nonblocking(socket_t sock, bool nonblocking);
bool keep_alive(const std::atomic<socket_t> &svr_sock, socket_t sock,
                time_t keep_alive_timeout_sec,
                time_t keep_alive_check_interval_usec);
void calc_actual_timeout(time_t max_timeout_msec, time_t duration_msec,
                         time_t timeout_sec, time_t timeout_usec,
                         time_t &actual_timeout_sec,
                         time_t &actual_timeout_usec);
void get_remote_ip_and_port(socket_t sock, std::string &ip, int &port);
void get_local_ip_and_port(socket_t sock, std::string &ip, int &port);
bool parse_www_authenticate(const Response &res,
                            std::map<std::string, std::string> &auth,
                            bool is_proxy);
std::string random_string(size_t length);
std::string make_host_and_port_string_always_port(const std::string &host,
                                                  int port);

template <typename T>
bool
process_server_socket_core(const std::atomic<socket_t> &svr_sock, socket_t sock,
                           size_t keep_alive_max_count,
                           time_t keep_alive_timeout_sec,
                           time_t keep_alive_check_interval_usec, T callback) {
  assert(keep_alive_max_count > 0);
  auto ret = false;
  auto count = keep_alive_max_count;
  while (count > 0 &&
         keep_alive(svr_sock, sock, keep_alive_timeout_sec,
                    keep_alive_check_interval_usec)) {
    auto close_connection = count == 1;
    auto connection_closed = false;
    ret = callback(close_connection, connection_closed);
    if (!ret || connection_closed) { break; }
    count--;
  }
  return ret;
}

#ifdef CPPHTTPLIB_SSL_ENABLED
// ssl.cc
std::pair<std::string, std::string> make_digest_authentication_header(
    const Request &req, const std::map<std::string, std::string> &auth,
    size_t cnonce_count, const std::string &cnonce, const std::string &username,
    const std::string &password, bool is_proxy = false);
bool setup_client_tls_session(const std::string &host, tls::ctx_t &ctx,
                              tls::session_t &session, socket_t sock,
                              bool server_certificate_verification,
                              const std::string &ca_cert_file_path,
                              tls::ca_store_t ca_cert_store,
                              time_t timeout_sec, time_t timeout_usec);
#endif

} // namespace detail

#ifdef CPPHTTPLIB_SSL_ENABLED
/*
 * TLS abstraction layer - internal function declarations
 * These are implementation details and not part of the public API.
 */
namespace tls {

// Client context
ctx_t create_client_context();
void free_context(ctx_t ctx);
bool set_min_version(ctx_t ctx, Version version);
bool load_ca_pem(ctx_t ctx, const char *pem, size_t len);
bool load_ca_file(ctx_t ctx, const char *file_path);
bool load_ca_dir(ctx_t ctx, const char *dir_path);
bool load_system_certs(ctx_t ctx);
bool set_client_cert_pem(ctx_t ctx, const char *cert, const char *key,
                         const char *password);
bool set_client_cert_file(ctx_t ctx, const char *cert_path,
                          const char *key_path, const char *password);

// Server context
ctx_t create_server_context();
bool set_server_cert_pem(ctx_t ctx, const char *cert, const char *key,
                         const char *password);
bool set_server_cert_file(ctx_t ctx, const char *cert_path,
                          const char *key_path, const char *password);
bool set_client_ca_file(ctx_t ctx, const char *ca_file, const char *ca_dir);
void set_verify_client(ctx_t ctx, bool require);

// Session management
session_t create_session(ctx_t ctx, socket_t sock);
void free_session(session_t session);
bool set_sni(session_t session, const char *hostname);
bool set_hostname(session_t session, const char *hostname);

// Handshake (non-blocking capable)
TlsError connect(session_t session);
TlsError accept(session_t session);

// Handshake with timeout (blocking until timeout)
bool connect_nonblocking(session_t session, socket_t sock, time_t timeout_sec,
                         time_t timeout_usec, TlsError *err);
bool accept_nonblocking(session_t session, socket_t sock, time_t timeout_sec,
                        time_t timeout_usec, TlsError *err);

// I/O (non-blocking capable)
ssize_t read(session_t session, void *buf, size_t len, TlsError &err);
ssize_t write(session_t session, const void *buf, size_t len, TlsError &err);
int pending(const_session_t session);
void shutdown(session_t session, bool graceful);

// Connection state
bool is_peer_closed(session_t session, socket_t sock);

// Certificate verification
cert_t get_peer_cert(const_session_t session);
void free_cert(cert_t cert);
bool verify_hostname(cert_t cert, const char *hostname);
uint64_t hostname_mismatch_code();
long get_verify_result(const_session_t session);

// Certificate introspection
std::string get_cert_subject_cn(cert_t cert);
std::string get_cert_issuer_name(cert_t cert);
bool get_cert_sans(cert_t cert, std::vector<SanEntry> &sans);
bool get_cert_validity(cert_t cert, time_t &not_before, time_t &not_after);
std::string get_cert_serial(cert_t cert);
bool get_cert_der(cert_t cert, std::vector<unsigned char> &der);
const char *get_sni(const_session_t session);

// CA store management
ca_store_t create_ca_store(const char *pem, size_t len);
void free_ca_store(ca_store_t store);
bool set_ca_store(ctx_t ctx, ca_store_t store);
size_t get_ca_certs(ctx_t ctx, std::vector<cert_t> &certs);
std::vector<std::string> get_ca_names(ctx_t ctx);

// Dynamic certificate update (for servers)
bool update_server_cert(ctx_t ctx, const char *cert_pem, const char *key_pem,
                        const char *password);
bool update_server_client_ca(ctx_t ctx, const char *ca_pem);

// Certificate verification callback
bool set_verify_callback(ctx_t ctx, VerifyCallback callback);
long get_verify_error(const_session_t session);
std::string verify_error_string(long error_code);

// TlsError information
uint64_t peek_error();
uint64_t get_error();
std::string error_string(uint64_t code);

} // namespace tls
#endif // CPPHTTPLIB_SSL_ENABLED

} // namespace httplib

#endif // CPPHTTPLIB_INTERNAL_H
