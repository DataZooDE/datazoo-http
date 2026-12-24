#pragma once
// A server on loopback inside the test process. The test says what it does with each connection, byte by byte. Portable.
#include "datazoo/http/worker.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

namespace site {

#ifdef _WIN32
using Socket = SOCKET;
constexpr Socket kNone = INVALID_SOCKET;
inline void CloseSocket(Socket s) {
	closesocket(s);
}
constexpr int kBoth = SD_BOTH;
struct Winsock {
	Winsock() {
		WSADATA data;
		WSAStartup(MAKEWORD(2, 2), &data);
	}
};
inline Winsock winsock;
#else
using Socket = int;
constexpr Socket kNone = -1;
inline void CloseSocket(Socket s) {
	close(s);
}
constexpr int kBoth = SHUT_RDWR;
#endif

// ---------------------------------------------------------------------------------------------------------------------------
// Certificates, made when the tests start

struct Pem {
	std::string cert, key;
};

inline std::string Drain(BIO *bio) {
	char *data = nullptr;
	const auto n = BIO_get_mem_data(bio, &data);
	std::string out(data, static_cast<size_t>(n));
	BIO_free(bio);
	return out;
}

class Authority {
public:
	explicit Authority(const char *name) {
		key = NewKey();
		cert = Make(name, key, "", true, nullptr, key);
	}
	~Authority() {
		X509_free(cert);
		EVP_PKEY_free(key);
	}
	Authority(const Authority &) = delete;
	std::string Cert() const {
		return Text(cert);
	}
	//! `names`: "DNS:localhost,IP:127.0.0.1". `same_key`: another certificate for the key of that one. `ends`: in seconds from now.
	Pem Issue(const char *name, const std::string &names, const Pem *same_key = nullptr, long ends = 86400) const {
		auto k = same_key ? ReadKey(same_key->key) : NewKey();
		auto c = Make(name, k, names, false, cert, key, ends);
		auto bio = BIO_new(BIO_s_mem());
		PEM_write_bio_PrivateKey(bio, k, nullptr, nullptr, 0, nullptr, nullptr);
		Pem out {Text(c), Drain(bio)};
		X509_free(c);
		EVP_PKEY_free(k);
		return out;
	}
	//! An intermediate authority signs: `cert` holds the leaf and the intermediate.
	Pem IssueThrough(const char *name, const std::string &names) const {
		auto middle_key = NewKey();
		auto middle = Make("intermediate", middle_key, "", true, cert, key);
		auto k = NewKey();
		auto c = Make(name, k, names, false, middle, middle_key);
		auto bio = BIO_new(BIO_s_mem());
		PEM_write_bio_PrivateKey(bio, k, nullptr, nullptr, 0, nullptr, nullptr);
		Pem out {Text(c) + Text(middle), Drain(bio)};
		X509_free(c);
		X509_free(middle);
		EVP_PKEY_free(k);
		EVP_PKEY_free(middle_key);
		return out;
	}

private:
	static EVP_PKEY *NewKey() {
		EVP_PKEY *k = nullptr;
		auto ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
		EVP_PKEY_keygen_init(ctx);
		EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
		EVP_PKEY_keygen(ctx, &k);
		EVP_PKEY_CTX_free(ctx);
		if (!k) {
			throw std::runtime_error("no key");
		}
		return k;
	}
	static EVP_PKEY *ReadKey(const std::string &pem) {
		auto bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
		auto k = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		return k;
	}
	static std::string Text(X509 *c) {
		auto bio = BIO_new(BIO_s_mem());
		PEM_write_bio_X509(bio, c);
		return Drain(bio);
	}
	static void Extend(X509 *c, X509 *issuer, int nid, const char *value) {
		X509V3_CTX ctx;
		X509V3_set_ctx(&ctx, issuer, c, nullptr, nullptr, 0);
		auto e = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
		if (!e) {
			throw std::runtime_error("bad certificate extension");
		}
		X509_add_ext(c, e, -1);
		X509_EXTENSION_free(e);
	}
	static X509 *Make(const char *name, EVP_PKEY *k, const std::string &names, bool authority, X509 *issuer, EVP_PKEY *issuer_key,
	                  long ends = 86400) {
		static std::atomic<long> serial {1};
		auto c = X509_new();
		X509_set_version(c, 2);
		ASN1_INTEGER_set(X509_get_serialNumber(c), serial++);
		X509_gmtime_adj(X509_getm_notBefore(c), -3600);
		X509_gmtime_adj(X509_getm_notAfter(c), ends);
		X509_set_pubkey(c, k);
		auto subject = X509_NAME_new();
		X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(name), -1, -1, 0);
		X509_set_subject_name(c, subject);
		X509_NAME_free(subject);
		X509_set_issuer_name(c, X509_get_subject_name(issuer ? issuer : c));
		Extend(c, issuer ? issuer : c, NID_basic_constraints, authority ? "critical,CA:TRUE" : "CA:FALSE");
		if (!names.empty()) {
			Extend(c, issuer ? issuer : c, NID_subject_alt_name, names.c_str());
		}
		X509_sign(c, issuer_key, EVP_sha256());
		return c;
	}
	EVP_PKEY *key;
	X509 *cert;
};

// ---------------------------------------------------------------------------------------------------------------------------

struct Asked {
	std::string line, headers, body; // headers: with a line break before and after each
	bool Has(const std::string &header_line) const {
		return headers.find("\r\n" + header_line + "\r\n") != std::string::npos;
	}
	bool Mentions(const std::string &text) const {
		return headers.find(text) != std::string::npos;
	}
};

class Site;

//! One accepted connection.
class Peer {
public:
	Peer(Site &site, Socket s) : site(site), socket(s) {
	}
	~Peer();
	//! At most n bytes; empty at the end or after an error.
	std::string Read(size_t n = 65536);
	bool Write(const std::string &data);
	//! False when the client is gone.
	bool Next(Asked &out, bool with_body = true);
	bool Answer(int status, const std::string &headers = "", const std::string &body = "") {
		return Write("HTTP/1.1 " + std::to_string(status) + " Text\r\n" + headers + "Content-Length: " + std::to_string(body.size()) +
		             "\r\n\r\n" + body);
	}
	//! Does nothing until the test is over.
	void Stall();
	//! Ends the connection with a reset instead of an orderly close.
	void Reset();
	bool StartTls(SSL_CTX *ctx);
	std::string ClientName() const;

	Site &site;
	Socket socket;
	SSL *ssl = nullptr;
	std::string buffer;
};

struct Options {
	const Pem *tls = nullptr;                // null: plain
	const Authority *client_ca = nullptr;    // asks for a client certificate and refuses without
	int newest_tls = TLS1_3_VERSION, oldest_tls = 0;
	const char *address = "127.0.0.1";
	bool nodelay = true;                     // false: a small write waits until the one before it is acknowledged
};

class Site {
public:
	Site(Options options, std::function<void(Peer &)> serve) : options(options), serve(std::move(serve)) {
		if (options.tls) {
			ctx = Context(*options.tls);
		}
		const bool six = strchr(options.address, ':') != nullptr;
		listener = ::socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
		sockaddr_storage at = {};
		socklen_t length;
		if (six) {
			auto &a = reinterpret_cast<sockaddr_in6 &>(at);
			a.sin6_family = AF_INET6;
			inet_pton(AF_INET6, options.address, &a.sin6_addr);
			length = sizeof(a);
		} else {
			auto &a = reinterpret_cast<sockaddr_in &>(at);
			a.sin_family = AF_INET;
			inet_pton(AF_INET, options.address, &a.sin_addr);
			length = sizeof(a);
		}
		if (bind(listener, reinterpret_cast<sockaddr *>(&at), length) != 0 || listen(listener, 64) != 0) {
			CloseSocket(listener);
			SSL_CTX_free(ctx);
			throw std::runtime_error("cannot listen");
		}
		getsockname(listener, reinterpret_cast<sockaddr *>(&at), &length);
		port = ntohs(six ? reinterpret_cast<sockaddr_in6 &>(at).sin6_port : reinterpret_cast<sockaddr_in &>(at).sin_port);
		acceptor = datazoo::http::StartWorker([this] { Accept(); });
	}
	~Site() {
		{
			std::lock_guard<std::mutex> guard(lock);
			over = true;
			for (auto s : open) {
				shutdown(s, kBoth);
			}
		}
		changed.notify_all();
		acceptor.join();
		CloseSocket(listener);
		for (auto &t : threads) {
			t.join();
		}
		SSL_CTX_free(ctx);
	}
	Site(const Site &) = delete;

	std::string Url(const std::string &target = "/", const std::string &host = "localhost") const {
		return (options.tls ? "https://" : "http://") + host + ":" + std::to_string(port) + target;
	}
	SSL_CTX *Context(const Pem &pem) const {
		auto c = SSL_CTX_new(TLS_server_method());
		SSL_CTX_set_security_level(c, 0);
		SSL_CTX_set_min_proto_version(c, options.oldest_tls);
		SSL_CTX_set_max_proto_version(c, options.newest_tls);
		auto bio = BIO_new_mem_buf(pem.cert.data(), static_cast<int>(pem.cert.size()));
		auto leaf = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
		SSL_CTX_use_certificate(c, leaf);
		X509_free(leaf);
		while (auto more = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
			SSL_CTX_add0_chain_cert(c, more);
		}
		ERR_clear_error();
		BIO_free(bio);
		bio = BIO_new_mem_buf(pem.key.data(), static_cast<int>(pem.key.size()));
		auto key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
		SSL_CTX_use_PrivateKey(c, key);
		EVP_PKEY_free(key);
		BIO_free(bio);
		if (options.client_ca) {
			const auto text = options.client_ca->Cert();
			bio = BIO_new_mem_buf(text.data(), static_cast<int>(text.size()));
			auto ca = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
			X509_STORE_add_cert(SSL_CTX_get_cert_store(c), ca);
			X509_free(ca);
			BIO_free(bio);
			SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
		}
		return c;
	}

	Options options;
	int port = 0;
	std::atomic<int> connections {0}, requests {0};
	std::mutex lock;
	std::condition_variable changed;
	bool over = false;

private:
	friend class Peer;
	void Accept() {
		while (true) {
			fd_set ready;
			FD_ZERO(&ready);
			FD_SET(listener, &ready);
			timeval wait {0, 20000};
			const int n = select(static_cast<int>(listener) + 1, &ready, nullptr, nullptr, &wait);
			std::lock_guard<std::mutex> guard(lock);
			if (over) {
				return;
			}
			if (n <= 0) {
				continue;
			}
			auto s = accept(listener, nullptr, nullptr);
			if (s == kNone) {
				continue;
			}
			const int on = 1, nodelay = options.nodelay;
			setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&nodelay), sizeof(nodelay));
#ifdef SO_NOSIGPIPE // macOS: a SIGPIPE goes to the process, so blocking it in the site's threads is not enough
			setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
			open.push_back(s);
			connections++;
			threads.push_back(datazoo::http::StartWorker([this, s] {
				Peer peer(*this, s);
				if (!ctx || peer.StartTls(ctx)) {
					serve(peer);
				}
			}));
		}
	}
	std::function<void(Peer &)> serve;
	SSL_CTX *ctx = nullptr;
	Socket listener;
	std::vector<Socket> open;
	std::vector<std::thread> threads;
	std::thread acceptor;
};

inline Peer::~Peer() {
	if (ssl) {
		SSL_shutdown(ssl);
		SSL_free(ssl);
	}
	std::lock_guard<std::mutex> guard(site.lock);
	for (auto it = site.open.begin(); it != site.open.end(); ++it) {
		if (*it == socket) {
			site.open.erase(it);
			break;
		}
	}
	if (socket != kNone) {
		CloseSocket(socket);
	}
}
inline bool Peer::StartTls(SSL_CTX *ctx) {
	ssl = SSL_new(ctx);
	SSL_set_fd(ssl, static_cast<int>(socket));
	return SSL_accept(ssl) == 1;
}
inline std::string Peer::Read(size_t n) {
	std::string out(n, '\0');
	const auto got = ssl ? SSL_read(ssl, &out[0], static_cast<int>(n)) : static_cast<int>(recv(socket, &out[0], static_cast<int>(n), 0));
	out.resize(got > 0 ? static_cast<size_t>(got) : 0);
	return out;
}
inline bool Peer::Write(const std::string &data) {
	for (size_t at = 0; at < data.size();) {
		const auto n = static_cast<int>(std::min<size_t>(data.size() - at, 1 << 20));
#ifdef MSG_NOSIGNAL
		constexpr int flags = MSG_NOSIGNAL;
#else
		constexpr int flags = 0;
#endif
		const auto sent = ssl ? SSL_write(ssl, data.data() + at, n) : static_cast<int>(send(socket, data.data() + at, n, flags));
		if (sent <= 0) {
			return false;
		}
		at += static_cast<size_t>(sent);
	}
	return true;
}
inline bool Peer::Next(Asked &out, bool with_body) {
	size_t end;
	while ((end = buffer.find("\r\n\r\n")) == std::string::npos) {
		auto more = Read();
		if (more.empty()) {
			return false;
		}
		buffer += more;
	}
	const auto line = buffer.find("\r\n");
	out.line = buffer.substr(0, line);
	out.headers = buffer.substr(line, end - line + 2);
	out.body.clear();
	buffer.erase(0, end + 4);
	site.requests++;
	const auto length_at = out.headers.find("\r\nContent-Length: ");
	const size_t length = length_at == std::string::npos ? 0 : std::stoull(out.headers.substr(length_at + 18));
	while (with_body && buffer.size() < length) {
		auto more = Read();
		if (more.empty()) {
			return false;
		}
		buffer += more;
	}
	if (with_body) {
		out.body = buffer.substr(0, length);
		buffer.erase(0, length);
	}
	return true;
}
inline void Peer::Stall() {
	std::unique_lock<std::mutex> guard(site.lock);
	site.changed.wait(guard, [&] { return site.over; });
}
inline void Peer::Reset() {
	linger now {1, 0};
	setsockopt(socket, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char *>(&now), sizeof(now));
	if (ssl) {
		SSL_set_quiet_shutdown(ssl, 1);
	}
	std::lock_guard<std::mutex> guard(site.lock);
	for (auto &s : site.open) {
		if (s == socket) {
			s = kNone; // the number may be somebody else's in a moment
			break;
		}
	}
	CloseSocket(socket);
	socket = kNone;
}
inline std::string Peer::ClientName() const {
	auto cert = ssl ? SSL_get_peer_certificate(ssl) : nullptr;
	if (!cert) {
		return "";
	}
	char name[256] = "";
	const auto at = X509_NAME_get_index_by_NID(X509_get_subject_name(cert), NID_commonName, -1);
	const auto data = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(X509_get_subject_name(cert), at));
	const auto n = std::min<size_t>(static_cast<size_t>(ASN1_STRING_length(data)), sizeof(name) - 1);
	memcpy(name, ASN1_STRING_get0_data(data), n);
	X509_free(cert);
	return name;
}

} // namespace site
