#pragma once
// Transport over DuckDB's httplib and OpenSSL, HTTP/1.1. Takes resolved values only: no environment, no DuckDB settings, no files
// except the system's trust store.
#include "datazoo/http/resolver.hpp"

#include <optional>

namespace datazoo {
namespace http {

struct TransportConfig {
	//! PEM text, so that the caller reads files its own way (DuckDB's file system and its sandbox).
	std::string ca_pem;          // trusted instead of the system's store; empty: the system's
	std::string client_cert_pem; // the certificate, then its intermediates
	std::string client_key_pem;  // not encrypted
	bool verify_server = true;   // certificate and host name
	//! The site's own certificate. If set, a site is accepted only with exactly this one, whatever its authority, names and dates are;
	//! `ca_pem` and `verify_server` then do not matter, and http:// is refused. For a peer whose certificate is known in advance, such
	//! as a server in the same process.
	std::optional<std::string> pinned_cert_pem;

	std::string proxy_host; // empty: none. An http:// proxy; https requests go through CONNECT
	int proxy_port = 0;
	std::string proxy_user, proxy_password;
	//! "*", a domain (its subdomains too, with or without a leading dot), an address or CIDR block; each may end in ":port".
	std::vector<std::string> no_proxy;

	std::chrono::milliseconds connect_timeout {30000}; // name lookup and connection; again for the TLS handshake
	std::chrono::milliseconds read_timeout {60000};    // without a byte moving, in either direction
	std::string user_agent = "datazoo-http";           // unless the request has one
	Lookup lookup;                                     // instead of the system's; for tests
};

//! Redirects are answers, cookies are ignored. gzip is asked for and undone, except for ranges: a decoded answer has no
//! content-encoding and content-length headers.
//!
//! Request::sink and Request::body_source are called on another thread, one call at a time, never after Send has returned. While
//! one of them runs, Send cannot return. What they throw reaches the caller of Send, and so does what Canceller::stopped throws;
//! that one is asked on the caller's thread.
class HttplibTransport : public Transport {
public:
	//! Throws std::invalid_argument for certificates and keys that cannot be used.
	explicit HttplibTransport(TransportConfig config);
	~HttplibTransport() override;

	std::unique_ptr<Connection> Open(const Origin &origin) override;
	std::string Identity(const Origin &origin) const override;

private:
	friend class HttplibConnection;
	struct Shared;
	std::shared_ptr<Shared> shared; // connections in the pool may outlive the transport
};

} // namespace http
} // namespace datazoo
