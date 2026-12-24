#include "datazoo/http/httplib_transport.hpp"

#include "datazoo/http/worker.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_EXPECT_100_THRESHOLD 0 // "Expect: 100-continue" would hold every body back for up to a second
// A namespace of our own, as these options differ from those of DuckDB's httplib in the same binary (see CMakeLists.txt).
#define duckdb_httplib_openssl datazoo_httplib
#include "httplib.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <zlib.h>

#include <algorithm>
#include <condition_variable>
#include <exception>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <system_error>

namespace datazoo {
namespace http {

namespace lib = datazoo_httplib;
using std::chrono::milliseconds;
using std::chrono::steady_clock;

namespace {
constexpr milliseconds kAsk {10};      // how often a request asks whether to stop
constexpr milliseconds kGrace {20};    // for a stopped request to end by itself before it is left behind
constexpr milliseconds kLongTry {4000}; // for an address that is not the last one; a lost first packet is repeated after 1 and 3 s
constexpr milliseconds kThere {1000};  // for the rest of an answer that came before the request was sent
constexpr size_t kMostAddresses = 8;
constexpr size_t kBlock = 65536;
constexpr size_t kMostReserved = size_t(64) << 20; // on the word of a site
constexpr size_t kRoomOfCaller = size_t(128) << 10; // a body from this size on is allocated by the caller's thread
constexpr const char *kOwnRequest = "x-datazoo-own"; // tells our request from the CONNECT to a proxy; never sent

//! OpenSSL 1.1 to 3 clean up when the process exits. A worker that was left behind may still be in it then, and the program would end
//! with a crash. Only the first use of OpenSSL in the process can say no, so this runs when the library is loaded.
[[maybe_unused]] const int kNoCleanupAtExit = OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, nullptr);

//! Has the time run out? The system may wake up a little early: Windows by up to one tick of its clock, 16 ms.
bool IsUp(steady_clock::duration waited, milliseconds limit) {
	return waited + milliseconds(20) >= limit;
}

template <class T, void (*FREE)(T *)>
struct Free {
	void operator()(T *p) const {
		FREE(p);
	}
};
using Certificate = std::unique_ptr<X509, Free<X509, X509_free>>;
using Key = std::unique_ptr<EVP_PKEY, Free<EVP_PKEY, EVP_PKEY_free>>;
using Store = std::unique_ptr<X509_STORE, Free<X509_STORE, X509_STORE_free>>;
struct FreeBio {
	void operator()(BIO *b) const {
		BIO_free(b);
	}
};
using Bio = std::unique_ptr<BIO, FreeBio>;

Bio Reader(const std::string &text) {
	return Bio(BIO_new_mem_buf(text.data(), static_cast<int>(text.size())));
}

//! For an encrypted key: fail instead of asking on the terminal.
int NoPassword(char *, int, int, void *) {
	return 0;
}

//! The whole certificate, signature included. Empty for none.
std::string Der(X509 *certificate) {
	unsigned char *data = nullptr;
	const int size = certificate ? i2d_X509(certificate, &data) : 0;
	std::string out(reinterpret_cast<char *>(data), size > 0 ? static_cast<size_t>(size) : 0);
	OPENSSL_free(data);
	return out;
}

//! The one certificate in the text. Throws std::invalid_argument.
std::string PinnedDer(const std::string &pem) {
	if (pem.empty()) {
		throw std::invalid_argument("the pinned certificate is empty");
	}
	auto in = Reader(pem);
	ERR_clear_error();
	const auto next = [&] { return Certificate(PEM_read_bio_X509_AUX(in.get(), nullptr, NoPassword, nullptr)); };
	const auto out = Der(next().get());
	const bool several = !out.empty() && next();
	const bool at_end = ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE; // rather than half a certificate
	ERR_clear_error();
	if (several) {
		throw std::invalid_argument("the pinned certificate must be a single one, and there are several");
	}
	if (out.empty() || !at_end) {
		throw std::invalid_argument("the pinned certificate cannot be read (it must be PEM)");
	}
	return out;
}

std::string Lower(std::string s) {
	for (auto &c : s) {
		c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
	}
	return s;
}

// ---------------------------------------------------------------------------------------------------------------------------
// The attempt's own handle of its socket. A copy, so that the number cannot come to mean another connection while we use it.

class SocketCopy {
public:
	SocketCopy() = default;
	SocketCopy(const SocketCopy &) = delete;
	~SocketCopy() {
		Close();
	}
	//! False if the system has no descriptor left.
	bool Set(socket_t original) {
		Close();
#ifdef _WIN32
		WSAPROTOCOL_INFOW info;
		if (WSADuplicateSocketW(original, GetCurrentProcessId(), &info) != 0) {
			return false;
		}
		copy = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
#else
		copy = fcntl(original, F_DUPFD_CLOEXEC, 0);
#endif
		return copy != INVALID_SOCKET;
	}
	//! Acknowledges now what has arrived. Without it, a peer that sends small pieces and collects them (Nagle's algorithm, the
	//! default of a socket) waits 40 ms before the next one: Linux delays acknowledgements on a connection in use. The system
	//! forgets the wish soon, so it is repeated.
	void Acknowledge() {
#ifdef __linux__
		lib::set_socket_opt(copy, IPPROTO_TCP, TCP_QUICKACK, 1);
#endif
	}
	//! Ends every wait on the connection, whoever is in it.
	void Shutdown() {
		if (copy != INVALID_SOCKET) {
#ifdef _WIN32
			shutdown(copy, SD_BOTH);
#else
			shutdown(copy, SHUT_RDWR);
#endif
		}
	}
	void Close() {
		if (copy != INVALID_SOCKET) {
#ifdef _WIN32
			closesocket(copy);
#else
			close(copy);
#endif
			copy = INVALID_SOCKET;
		}
	}

private:
	socket_t copy = INVALID_SOCKET;
};

// ---------------------------------------------------------------------------------------------------------------------------
// gzip. Our own, because httplib takes a stream that ends too early for a complete one.

class Gunzip {
public:
	~Gunzip() {
		if (started) {
			inflateEnd(&z);
		}
	}
	//! `out` returns false to stop. False if it did, or if this is not gzip.
	template <class RECEIVER>
	bool Feed(const char *data, size_t size, RECEIVER &&out) {
		if (!started && inflateInit2(&z, 15 + 16) != Z_OK) {
			return false;
		}
		started = true;
		z.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data));
		z.avail_in = static_cast<uInt>(size); // httplib's blocks are far below 4 GB
		do {
			if (ended) { // another member follows
				if (z.avail_in == 0) {
					return true;
				}
				inflateReset(&z);
				ended = false;
			}
			z.next_out = reinterpret_cast<Bytef *>(block);
			z.avail_out = sizeof(block);
			const int result = inflate(&z, Z_NO_FLUSH);
			if (result != Z_OK && result != Z_STREAM_END && result != Z_BUF_ERROR) {
				return false;
			}
			ended = result == Z_STREAM_END;
			const size_t n = sizeof(block) - z.avail_out;
			if (n > 0 && !out(block, n)) {
				return false;
			}
		} while (z.avail_in > 0 || z.avail_out == 0);
		return true;
	}
	bool Complete() const {
		return !started || ended;
	}

private:
	z_stream z = {};
	bool started = false, ended = false;
	char block[16384];
};

// ---------------------------------------------------------------------------------------------------------------------------

//! httplib's client with what belongs to it. Used by one worker at a time.
struct Client {
	std::unique_ptr<lib::ClientImpl> http;
	SSL *session = nullptr;   // of the open connection, if it is a secure one
	std::string distrust;     // why the certificate was not accepted
	bool broke = false;       // the last handshake: the connection ended, rather than one side refusing the other

	//! OpenSSL's info callback. httplib gives the reason only to callers that use its Result.
	static void Handshake(const SSL *ssl, int where, int result) {
		if (where != SSL_CB_CONNECT_EXIT || result > 0) {
			return;
		}
		// not SSL_get_error: OpenSSL has not finished with the failure yet
		const auto error = ERR_peek_last_error();
		const bool waits = BIO_should_retry(SSL_get_rbio(ssl)) || BIO_should_retry(SSL_get_wbio(ssl));
		bool broke = !waits && (error == 0 || ERR_GET_LIB(error) == ERR_LIB_SYS);
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING // OpenSSL 3; before it there is no error in the queue
		broke = broke || (ERR_GET_LIB(error) == ERR_LIB_SSL && ERR_GET_REASON(error) == SSL_R_UNEXPECTED_EOF_WHILE_READING);
#endif
		static_cast<Client *>(SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl)))->broke = broke;
	}

	//! OpenSSL's callback of the connection. After a failed write OpenSSL refuses to read, too, but the site may have said why it closes
	//! the connection. So the failure is told as "not now, for a special reason": then the session stays usable, and httplib gives up.
	//! With "not now" alone it would write 1000 times more, which takes 12 s on Windows.
	static long Written(BIO *bio, int what, const char *, size_t, int, long, int result, size_t *) {
		if (what == (BIO_CB_WRITE | BIO_CB_RETURN) && result <= 0 && !BIO_should_retry(bio)) {
			BIO_set_retry_special(bio);
		}
		return result;
	}

	//! Is something there to read that belongs to no request?
	bool Unasked() const {
		return (session && SSL_pending(session) > 0) || lib::detail::select_read(http->socket(), 0, 0) != 0;
	}
};

//! What the worker and the caller of Send share. The caller may leave before the worker ends: then the worker finds
//! `abandoned` and never touches the caller's request again.
struct Flight {
	std::mutex lock;
	std::condition_variable changed;
	size_t wanted_room = 0; // by the worker
	std::string room;
	// under the lock
	SocketCopy socket;
	bool stop = false;
	bool abandoned = false;
	bool busy = false;     // in the caller's sink or source
	bool opened = false;   // a socket of its own
	bool out = false;      // the request may be on its way
	bool answered = false; // there is a status
	bool repeated = false; // httplib wants to send a second time
	bool finished = false; // we have read the answer ourselves: whatever httplib does now does not matter
	bool sink_touched = false;
	bool done = false;
	std::exception_ptr thrown;
	Response response;

	// the worker's, then the caller's once it is done
	Failure failure = Failure::NONE;
	std::string error;
	bool distrusted = false;
	bool timed_out = false;
	bool reusable = false;

	void Shutdown() {
		std::lock_guard<std::mutex> guard(lock);
		socket.Shutdown();
	}
	void Acknowledge() {
		std::lock_guard<std::mutex> guard(lock);
		socket.Acknowledge();
	}
	//! An empty string with room for `size` bytes, allocated by the caller's thread. glibc keeps freed memory for the thread that
	//! allocated it, and the worker ends with the request: large bodies would add up in arenas that nobody uses.
	std::string Room(size_t size) {
		std::unique_lock<std::mutex> guard(lock);
		wanted_room = size;
		changed.notify_all();
		while (wanted_room && !stop && !abandoned) {
			changed.wait_for(guard, kAsk);
		}
		wanted_room = 0;
		return std::move(room);
	}
	void MakeRoom() {
		if (!wanted_room) {
			return;
		}
		try {
			room.reserve(wanted_room);
		} catch (const std::bad_alloc &) { // then the worker tries, and reports it
		}
		wanted_room = 0;
		changed.notify_all();
	}
	//! Runs the caller's code, unless the caller has gone or wants to go. False if it did not run or has thrown.
	template <class F>
	bool Borrow(F &&f) {
		{
			std::lock_guard<std::mutex> guard(lock);
			if (stop || abandoned || thrown) {
				return false;
			}
			busy = true;
		}
		std::exception_ptr error_now;
		try {
			f();
		} catch (...) {
			error_now = std::current_exception();
		}
		std::lock_guard<std::mutex> guard(lock);
		busy = false;
		thrown = error_now;
		changed.notify_all();
		return !error_now;
	}
};

bool IsConnect(lib::Error e) {
	return e == lib::Error::Connection || e == lib::Error::ConnectionTimeout;
}
} // namespace

// ---------------------------------------------------------------------------------------------------------------------------

struct HttplibTransport::Shared {
	TransportConfig config;
	Certificate client_cert;
	std::vector<Certificate> client_chain;
	Key client_key;
	std::string pinned; // the certificate as DER; empty: none
	std::unique_ptr<Resolver> resolver; // only for a lookup of the configuration's
	std::string identity, identity_with_proxy;

	explicit Shared(TransportConfig config);
	bool ThroughProxy(const Origin &origin) const;
	std::shared_ptr<Client> MakeClient(const Origin &origin, const std::string &host) const;
	Resolver &Names() const {
		return resolver ? *resolver : Resolver::Shared();
	}

private:
	//! Parsed once, as that is most of the cost of a new connection. Null: httplib reads the system's store itself.
	X509_STORE *Trusted() const;
	mutable std::once_flag trusted_once;
	mutable Store trusted;
};

HttplibTransport::Shared::Shared(TransportConfig config_p) : config(std::move(config_p)) {
	if (!config.ca_pem.empty()) {
		std::call_once(trusted_once, [&] {
			trusted.reset(static_cast<X509_STORE *>(lib::tls::create_ca_store(config.ca_pem.data(), config.ca_pem.size())));
		});
		if (!trusted || sk_X509_OBJECT_num(X509_STORE_get0_objects(trusted.get())) < 1) {
			ERR_clear_error();
			throw std::invalid_argument("the CA file holds no certificate");
		}
	}
	if (config.client_cert_pem.empty() != config.client_key_pem.empty()) {
		throw std::invalid_argument("a client certificate needs a key and a key needs a certificate");
	}
	if (!config.client_cert_pem.empty()) {
		auto in = Reader(config.client_cert_pem);
		client_cert.reset(PEM_read_bio_X509_AUX(in.get(), nullptr, NoPassword, nullptr));
		while (auto more = client_cert ? PEM_read_bio_X509(in.get(), nullptr, NoPassword, nullptr) : nullptr) {
			client_chain.emplace_back(more);
		}
		client_key.reset(PEM_read_bio_PrivateKey(Reader(config.client_key_pem).get(), nullptr, NoPassword, nullptr));
		const bool fits = client_cert && client_key && X509_check_private_key(client_cert.get(), client_key.get()) == 1;
		ERR_clear_error();
		if (!client_cert) {
			throw std::invalid_argument("the client certificate cannot be read");
		}
		if (!client_key) {
			throw std::invalid_argument("the client key cannot be read (it must be PEM and not encrypted)");
		}
		if (!fits) {
			throw std::invalid_argument("the client key does not belong to the client certificate");
		}
	}
	if (config.pinned_cert_pem) {
		pinned = PinnedDer(*config.pinned_cert_pem);
	}
	if (config.lookup) {
		resolver.reset(new Resolver(config.lookup));
	}
	const auto hash = [](const std::vector<std::string> &parts) {
		std::string all;
		for (auto &part : parts) {
			all += std::to_string(part.size()) + ":" + part;
		}
		unsigned char digest[EVP_MAX_MD_SIZE];
		unsigned int size = 0;
		if (EVP_Digest(all.data(), all.size(), digest, &size, EVP_sha256(), nullptr) != 1) {
			throw std::runtime_error("SHA-256 is not available");
		}
		std::string out;
		for (unsigned int i = 0; i < size; i++) {
			out += "0123456789abcdef"[digest[i] >> 4];
			out += "0123456789abcdef"[digest[i] & 15];
		}
		return out;
	};
	std::vector<std::string> parts {config.ca_pem, config.client_cert_pem, config.client_key_pem, config.verify_server ? "1" : "0", pinned};
	identity = hash(parts);
	parts.insert(parts.end(), {config.proxy_host, std::to_string(config.proxy_port), config.proxy_user, config.proxy_password});
	identity_with_proxy = hash(parts);
}

X509_STORE *HttplibTransport::Shared::Trusted() const {
#ifndef _WIN32 // there httplib also asks the system itself, which fetches authorities it does not have yet
	std::call_once(trusted_once, [&] {
#ifdef __APPLE__
		auto context = static_cast<SSL_CTX *>(lib::tls::create_client_context());
		if (context && lib::tls::load_system_certs(context)) {
			auto store = SSL_CTX_get_cert_store(context);
			X509_STORE_up_ref(store);
			trusted.reset(store);
		}
		SSL_CTX_free(context);
#else
		trusted.reset(X509_STORE_new());
		// OpenSSL's own places, which are wrong for an OpenSSL that was built elsewhere: then the usual ones
		X509_STORE_set_default_paths(trusted.get());
		for (auto file : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
		                  "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/cert.pem"}) {
			if (sk_X509_OBJECT_num(X509_STORE_get0_objects(trusted.get())) > 0) {
				break;
			}
			X509_STORE_load_locations(trusted.get(), file, nullptr);
		}
#endif
		ERR_clear_error();
	});
#endif
	return trusted.get();
}

bool HttplibTransport::Shared::ThroughProxy(const Origin &origin) const {
	if (config.proxy_host.empty()) {
		return false;
	}
	std::vector<lib::detail::NoProxyEntry> entries;
	for (auto text : config.no_proxy) {
		text.erase(0, text.find_first_not_of(" \t"));
		text.erase(text.find_last_not_of(" \t") + 1);
		const auto colon = text.rfind(':');
		if (colon != std::string::npos && colon > 0 && (text.find(':') == colon || text[colon - 1] == ']')) {
			if (text.substr(colon + 1) != std::to_string(origin.port)) {
				continue;
			}
			text.erase(colon);
		}
		lib::detail::NoProxyEntry entry;
		if (lib::detail::parse_no_proxy_entry(text, entry)) {
			entries.push_back(entry);
		}
	}
	return !lib::detail::host_matches_no_proxy(lib::detail::normalize_target(origin.host), entries);
}

std::shared_ptr<Client> HttplibTransport::Shared::MakeClient(const Origin &origin, const std::string &host) const {
	auto client = std::make_shared<Client>();
	if (origin.Secure()) {
		std::unique_ptr<lib::SSLClient> tls(new lib::SSLClient(host, origin.port));
		auto context = static_cast<SSL_CTX *>(tls->tls_context());
		if (!context) {
			throw std::runtime_error("OpenSSL cannot be set up");
		}
		// Closing says nothing and waits for nothing. An answer cut short is noticed by its own length.
		SSL_CTX_set_quiet_shutdown(context, 1);
		SSL_CTX_set_app_data(context, client.get());
		SSL_CTX_set_info_callback(context, Client::Handshake);
		if (client_cert) {
			bool ok = SSL_CTX_use_certificate(context, client_cert.get()) == 1;
			for (auto &c : client_chain) {
				ok = ok && SSL_CTX_add1_chain_cert(context, c.get()) == 1;
			}
			if (!ok || SSL_CTX_use_PrivateKey(context, client_key.get()) != 1) {
				ERR_clear_error();
				throw std::runtime_error("OpenSSL refuses the client certificate");
			}
		}
		const bool verify = config.verify_server || !pinned.empty();
		tls->enable_server_certificate_verification(verify);
		tls->enable_server_hostname_verification(verify);
		// for a pinned certificate one that trusts nobody: then httplib refuses all that the verifier below has not accepted
		auto store = !pinned.empty() ? X509_STORE_new() : verify ? Trusted() : nullptr;
		if (store) {
			if (pinned.empty()) {
				X509_STORE_up_ref(store); // httplib takes one reference
			}
			tls->set_ca_cert_store(store);
		}
		auto c = client.get();
		// Called after every handshake. Without a pinned certificate it only looks on, and httplib decides.
		tls->set_session_verifier([c, pinned = pinned](lib::tls::session_t session) {
			c->session = static_cast<SSL *>(session);
			BIO_set_callback_ex(SSL_get_wbio(c->session), Client::Written);
			if (!pinned.empty()) {
				// The dates do not count, so an expired one is accepted. They say how long an authority vouches for the certificate, and
				// here none is asked: whoever pinned it knows the peer, and ends that by pinning another one. Refusing it would cut off a
				// peer that is known, and keep out nobody.
				const bool same = Der(Certificate(SSL_get_peer_certificate(c->session)).get()) == pinned;
				c->distrust = same ? "" : "it is not the pinned one";
				return same ? lib::SSLVerifierResponse::CertificateAccepted : lib::SSLVerifierResponse::CertificateRejected;
			}
			const auto result = SSL_get_verify_result(c->session);
			c->distrust = result == X509_V_OK ? "" : X509_verify_cert_error_string(result);
			return lib::SSLVerifierResponse::NoDecisionMade;
		});
		client->http = std::move(tls);
	} else {
		client->http.reset(new lib::ClientImpl(host, origin.port));
	}
	auto &http = *client->http;
	http.set_keep_alive(true);
	http.set_tcp_nodelay(true);
	http.set_follow_location(false);
	http.set_path_encode(false);
	http.set_decompress(false);
	http.set_read_timeout(config.read_timeout);
	http.set_write_timeout(config.read_timeout);
	return client;
}

// ---------------------------------------------------------------------------------------------------------------------------

namespace {
//! The open connection of a client, after the bytes that somebody has already read from it.
class Rest : public lib::Stream {
public:
	Rest(Client &client, std::string first_p, milliseconds wait) : first(std::move(first_p)) {
		const auto s = static_cast<time_t>(wait.count() / 1000), us = static_cast<time_t>(wait.count() % 1000 * 1000);
		const auto socket = client.http->socket();
		if (client.session) {
			then.reset(new lib::detail::SSLSocketStream(socket, client.session, s, us, s, us));
		} else {
			then.reset(new lib::detail::SocketStream(socket, s, us, s, us));
		}
	}
	ssize_t read(char *to, size_t size) override {
		if (at == first.size()) {
			return then->read(to, size);
		}
		const auto n = first.copy(to, size, at);
		at += n;
		return static_cast<ssize_t>(n);
	}
	bool is_readable() const override {
		return at < first.size() || then->is_readable();
	}
	bool wait_readable() const override {
		return at < first.size() || then->wait_readable();
	}
	bool wait_writable() const override {
		return then->wait_writable();
	}
	ssize_t write(const char *from, size_t size) override {
		return then->write(from, size);
	}
	void get_remote_ip_and_port(std::string &ip, int &port) const override {
		then->get_remote_ip_and_port(ip, port);
	}
	void get_local_ip_and_port(std::string &ip, int &port) const override {
		then->get_local_ip_and_port(ip, port);
	}
	socket_t socket() const override {
		return then->socket();
	}
	time_t duration() const override {
		return then->duration();
	}

private:
	std::string first;
	size_t at = 0;
	std::unique_ptr<lib::Stream> then;
};

//! One request, on the worker's thread. Owns everything it needs; the caller's request only through Flight::Borrow.
struct Work {
	std::shared_ptr<Flight> flight;
	std::shared_ptr<Client> client;
	const TransportConfig *config;
	std::shared_ptr<const void> config_owner;
	Origin origin;
	std::string host; // without brackets
	bool through_proxy = false;
	std::vector<std::string> addresses; // where to connect to: the site's or the proxy's

	const Request *request; // the caller's
	lib::Request message;
	bool in_between = false; // httplib takes what follows an answer in between for the body of that one
	bool has_sink = false, has_head = false, has_source = false, decode = false;
	size_t max_body_bytes = 0;
	uint64_t to_send = 0;

	// what happened
	uint64_t handed_over = 0;
	size_t received = 0;
	std::string body;
	std::unique_ptr<Gunzip> gunzip;
	Failure reason = Failure::NONE; // found by us rather than by httplib
	std::string reason_text;
	int early_status = 0; // of an answer that came before the request was sent and is not complete
	steady_clock::time_point last_progress = steady_clock::now();

	bool Give(Failure failure, std::string text) {
		reason = failure;
		reason_text = std::move(text);
		return false;
	}
	std::string Where() const {
		return origin.host + ":" + std::to_string(origin.port);
	}

	//! httplib is about to send the headers of `message` or of a CONNECT. Until here nothing has reached the site.
	ssize_t WriteHeaders(lib::Stream &stream, lib::Headers headers) { // a copy: the mark must be there if httplib repeats
		const bool own = headers.erase(kOwnRequest) > 0;
		if (through_proxy && !config->proxy_user.empty() && (!own || !origin.Secure())) {
			headers.emplace("Proxy-Authorization", "Basic " + lib::detail::base64_encode(config->proxy_user + ":" + config->proxy_password));
		}
		if (own) {
			std::lock_guard<std::mutex> guard(flight->lock);
			if (flight->stop || flight->abandoned || flight->out) {
				flight->repeated = flight->out;
				flight->socket.Shutdown(); // httplib would wait for an answer all the same
				return -1;
			}
			flight->out = true;
		}
		last_progress = steady_clock::now();
		return lib::detail::write_headers(stream, headers);
	}

	//! A socket httplib is about to connect.
	void Prepare(socket_t socket) {
#ifdef SO_NOSIGPIPE
		lib::set_socket_opt(socket, SOL_SOCKET, SO_NOSIGPIPE, 1);
#endif
		client->session = nullptr;
		client->http->set_connection_timeout(config->connect_timeout); // from here on: for the TLS handshake
		std::lock_guard<std::mutex> guard(flight->lock);
		if (flight->out) { // httplib repeats a request if the connection closes right after it
			flight->repeated = true;
			flight->changed.notify_all();
		}
		flight->opened = true;
		if (!flight->socket.Set(socket)) {
			flight->stop = true; // could not be cancelled: does not start
			Give(Failure::CONNECT, "cannot connect to " + Where() + ": too many open files");
		}
	}

	bool Provide(size_t offset, size_t length, lib::DataSink &sink) {
		std::string block(std::min(length, kBlock), '\0');
		size_t n = 0;
		if (!flight->Borrow([&] {
			    if (has_source) {
				    n = request->body_source(offset, &block[0], block.size());
			    } else {
				    n = request->body.copy(&block[0], block.size(), offset);
			    }
		    }) ||
		    n == 0 || n > block.size()) {
			Give(Failure::SINK, "the source of the request's body ended too early");
			flight->Shutdown();
			return false;
		}
		last_progress = steady_clock::now();
		if (!sink.write(block.data(), n)) {
			ReadEarlyAnswer();
			flight->Shutdown(); // else httplib may wait for an answer
			return true; // httplib knows that it failed
		}
		last_progress = steady_clock::now();
		handed_over += n;
		return true;
	}

	void TakeStatus(const lib::Response &r, bool decoded) {
		Response out;
		out.status = r.status;
		for (auto &h : r.headers) {
			auto name = Lower(h.first);
			if (decoded && (name == "content-encoding" || name == "content-length")) {
				continue;
			}
			out.headers.emplace_back(std::move(name), h.second);
			out.names.push_back(h.first);
		}
		std::lock_guard<std::mutex> guard(flight->lock);
		flight->answered = true;
		flight->response = std::move(out);
	}

	static bool InBetween(int status) {
		return status >= 100 && status < 200 && status != 101;
	}
	//! Reads an answer the way httplib does, for the two cases in which it does not: after an answer in between other than 100, and
	//! after a request that could not be sent to the end. True: it is complete, and the caller has it.
	bool ReadAnswer(std::string first, milliseconds wait) {
		Rest stream(*client, std::move(first), wait);
		lib::Response r;
		do {
			r = lib::Response();
			char line[2048];
			lib::detail::stream_line_reader reader(stream, line, sizeof(line));
			if (!reader.getline() || !lib::detail::parse_status_line(reader.ptr(), r.version, r.status, r.reason) ||
			    !lib::detail::read_headers(stream, r.headers)) {
				return false;
			}
		} while (InBetween(r.status));
		if (r.status == 204) {
			TakeStatus(r, false);
			if (!Announce()) {
				return false;
			}
		} else {
			int unused = 0;
			if (!Begin(r) || (r.status != 304 && !lib::detail::read_content(
			                                          stream, r, std::numeric_limits<size_t>::max(), unused, nullptr,
			                                          [this](const char *d, size_t n, size_t, size_t) { return Receive(d, n); }, false))) {
				return false;
			}
			if (gunzip && !gunzip->Complete()) {
				return Give(Failure::RECEIVE, "the answer of " + origin.host + " ends in the middle");
			}
		}
		std::lock_guard<std::mutex> guard(flight->lock);
		flight->response.body = std::move(body);
		flight->finished = true;
		flight->changed.notify_all();
		return true;
	}
	//! A site that refuses a large body answers and closes the connection, and the answer says why.
	void ReadEarlyAnswer() {
		if (ReadAnswer("", std::min<milliseconds>(config->read_timeout, kThere)) || (reason != Failure::NONE && reason != Failure::RECEIVE)) {
			return;
		}
		// cut off: nobody may take the request for answered
		reason = Failure::NONE;
		std::lock_guard<std::mutex> guard(flight->lock);
		early_status = flight->answered ? flight->response.status : 0;
		flight->answered = false;
		flight->response = Response();
	}

	//! Status and headers are there, a body may follow.
	bool Begin(const lib::Response &r) {
		last_progress = steady_clock::now();
		flight->Acknowledge();
		const auto encoding = Lower(r.get_header_value("Content-Encoding"));
		const bool zipped = decode && (encoding == "gzip" || encoding == "x-gzip");
		TakeStatus(r, zipped);
		if (r.status < 200) {
			return Give(Failure::RECEIVE, origin.host + " sent an answer that cannot be understood (status " + std::to_string(r.status) + ")");
		}
		if (r.status == 304) {
			return true; // its length is that of a body that does not come
		}
		if (zipped) {
			gunzip.reset(new Gunzip());
		} else if (decode && !encoding.empty() && encoding != "identity") {
			return Give(Failure::RECEIVE, origin.host + " sent an answer encoded as " + encoding + ", which nobody asked for");
		}
		if (!zipped && !lib::detail::is_chunked_transfer_encoding(r.headers)) {
			const auto size = r.get_header_value_u64("Content-Length");
			if (size > max_body_bytes) {
				return TooLarge();
			}
			if (message.method != "HEAD" && !(has_sink && r.status < 300)) {
				// growing piece by piece ends at up to twice the size, for as long as the body lives
				const auto room = std::min<size_t>(size, kMostReserved);
				if (room >= kRoomOfCaller) {
					body = flight->Room(room);
				}
				body.reserve(room);
			}
		}
		return Announce();
	}
	//! Tells the caller of a sink what is coming.
	bool Announce() {
		Response head;
		{
			std::lock_guard<std::mutex> guard(flight->lock);
			head = flight->response;
		}
		if (!has_head || head.status < 200 || head.status > 299) {
			return true;
		}
		bool wanted = false;
		return flight->Borrow([&] { wanted = request->on_head(head); }) && wanted ? true : Give(Failure::SINK, "the receiver of the answer gave up");
	}
	bool TooLarge() {
		return Give(Failure::TOO_LARGE, "the answer is larger than " + std::to_string(max_body_bytes) + " bytes");
	}
	bool Receive(const char *data, size_t size) {
		last_progress = steady_clock::now();
		if (size < CPPHTTPLIB_RECV_BUFSIZ) { // else more is on its way: bulk data does not pay for a call per block
			flight->Acknowledge();
		}
		if (!gunzip) {
			return Keep(data, size);
		}
		if (gunzip->Feed(data, size, [&](const char *d, size_t n) { return Keep(d, n); })) {
			return true;
		}
		return reason == Failure::NONE ? Give(Failure::RECEIVE, "the answer of " + origin.host + " is not valid gzip") : false;
	}
	bool Keep(const char *data, size_t size) {
		if (size > max_body_bytes - received) {
			return TooLarge();
		}
		received += size;
		int status;
		{
			std::lock_guard<std::mutex> guard(flight->lock);
			if (flight->stop || flight->abandoned) {
				return Give(Failure::RECEIVE, "stopped");
			}
			status = flight->response.status;
		}
		if (!has_sink || status < 200 || status > 299) {
			body.append(data, size);
			return true;
		}
		bool more = false;
		const bool ran = flight->Borrow([&] {
			{
				std::lock_guard<std::mutex> guard(flight->lock);
				flight->sink_touched = true;
			}
			more = request->sink(data, size);
		});
		return ran && more ? true : Give(Failure::SINK, "the receiver of the answer gave up");
	}

	void Run() {
		auto &http = *client->http;
		client->distrust.clear();
		client->broke = false;
		message.response_handler = [this](const lib::Response &r) {
			in_between = InBetween(r.status);
			return in_between || Begin(r);
		};
		message.content_receiver = [this](const char *d, size_t n, size_t, size_t) {
			if (in_between) { // the first block is all that httplib had read ahead
				ReadAnswer(std::string(d, n), config->read_timeout);
				return false;
			}
			return Receive(d, n);
		};
		if (to_send > 0) {
			message.content_length_ = static_cast<size_t>(to_send);
			message.content_provider_ = [this](size_t offset, size_t length, lib::DataSink &sink) { return Provide(offset, length, sink); };
		}
		http.set_header_writer([this](lib::Stream &s, lib::Headers &h) { return WriteHeaders(s, h); });
		http.set_socket_options([this](socket_t s) { Prepare(s); });
		if (http.is_socket_open()) {
			if (client->Unasked()) { // closed by the site, or holding bytes that would pass for the next answer
				http.stop();
			} else {
				std::lock_guard<std::mutex> guard(flight->lock);
				flight->stop = !flight->socket.Set(http.socket()) || flight->stop;
			}
		}

		lib::Response answer;
		auto error = lib::Error::Success;
		bool ok = false;
		const auto start = steady_clock::now();
		for (size_t i = 0; i < addresses.size(); i++) {
			const auto left = config->connect_timeout - std::chrono::duration_cast<milliseconds>(steady_clock::now() - start);
			if (left.count() <= 0) {
				break;
			}
			const auto others = static_cast<int>(addresses.size() - i);
			http.set_connection_timeout(others == 1 ? left : std::max(milliseconds(1), std::min<milliseconds>(left / others, kLongTry)));
			if (http.is_socket_open()) {
				// set_proxy would close it
			} else if (through_proxy) {
				http.set_proxy(addresses[i], config->proxy_port);
			} else {
				http.set_hostname_addr_map({{host, addresses[i]}});
			}
			answer = lib::Response();
			error = lib::Error::Success;
			ok = http.send(message, answer, error);
			std::lock_guard<std::mutex> guard(flight->lock);
			if (ok || !IsConnect(error) || flight->out || flight->stop) {
				break;
			}
		}
		Judge(ok, error, answer, steady_clock::now() - start);
		ERR_clear_error();
	}

	void Judge(bool ok, lib::Error error, const lib::Response &answer, steady_clock::duration took) {
		auto &http = *client->http;
		bool out, answered;
		{
			std::lock_guard<std::mutex> guard(flight->lock);
			if (flight->finished) {
				return; // the connection is not used again: httplib has lost count of it
			}
			out = flight->out;
			answered = flight->answered;
		}
		if (ok && out && reason == Failure::NONE && !InBetween(answer.status)) {
			if (!answered) { // nothing but a status, as for HEAD
				TakeStatus(answer, false);
			}
			if (gunzip && !gunzip->Complete()) {
				Give(Failure::RECEIVE, "the answer of " + origin.host + " ends in the middle");
			} else if (answered || Announce()) {
				flight->reusable = http.is_socket_open() && !client->Unasked() && Lower(answer.get_header_value("Connection")).find("close") == std::string::npos;
				std::lock_guard<std::mutex> guard(flight->lock);
				flight->response.body = std::move(body);
				return;
			}
		}
		if (http.is_socket_open()) {
			http.stop();
		}
		auto failure = reason;
		auto text = reason_text;
		if (failure == Failure::NONE && !out) {
			const auto status = std::to_string(answer.status);
			const bool late = error == lib::Error::ConnectionTimeout || IsUp(took, config->connect_timeout);
			switch (error) {
			case lib::Error::SSLServerVerification:
			case lib::Error::SSLLoadingCerts:
				failure = Failure::TLS;
				flight->distrusted = true;
				text = "the certificate of " + origin.host + " is not trusted" + (client->distrust.empty() ? "" : ": " + client->distrust);
				break;
			case lib::Error::SSLServerHostnameVerification:
				failure = Failure::TLS;
				flight->distrusted = true;
				text = "the certificate is not for " + origin.host;
				break;
			case lib::Error::SSLConnection:
				if (client->broke) {
					failure = Failure::CONNECT;
					text = "no secure connection to " + origin.host + ": the connection broke during the TLS handshake";
					break;
				}
				failure = Failure::TLS;
				text = "no secure connection to " + origin.host + ": " +
				       (late ? "no answer in time" : "the TLS handshake failed");
				flight->timed_out = late;
				break;
			default:
				failure = Failure::CONNECT;
				flight->timed_out = late && answer.status <= 0;
				if (!through_proxy) {
					text = "cannot connect to " + Where() + (error == lib::Error::ConnectionTimeout ? ": no answer in time" : "");
				} else if (answer.status > 0) {
					text = "the proxy " + config->proxy_host + " refused to connect to " + Where() + " (status " + status + ")";
				} else {
					text = "cannot connect to " + Where() + " through the proxy " + config->proxy_host;
				}
			}
		}
		if (failure == Failure::NONE) {
			const bool late = IsUp(steady_clock::now() - last_progress, config->read_timeout);
			flight->timed_out = late;
			if (handed_over < to_send || error == lib::Error::Write) {
				failure = Failure::SEND;
				if (early_status) { // the site did not want to read on
					text = origin.host + " answered with status " + std::to_string(early_status) + " before it had the whole request, and the answer ends in the middle";
				} else {
					text = late ? origin.host + " did not take the request in time" : "the connection to " + origin.host + " broke while the request was sent";
				}
			} else {
				failure = Failure::RECEIVE;
				if (late) {
					text = "no data from " + origin.host + " in time";
				} else if (answered) {
					text = "the answer of " + origin.host + " ends in the middle";
				} else {
					text = origin.host + " closed the connection before it answered";
				}
			}
		}
		flight->failure = failure;
		flight->error = std::move(text);
	}
};
} // namespace

class HttplibConnection : public Connection {
public:
	HttplibConnection(std::shared_ptr<const HttplibTransport::Shared> shared_p, const Origin &origin_p)
	    : shared(std::move(shared_p)), origin(origin_p), host(origin_p.host), through_proxy(shared->ThroughProxy(origin_p)) {
		if (host.size() > 2 && host.front() == '[' && host.back() == ']') {
			host = host.substr(1, host.size() - 2);
		}
	}

	Attempt Send(const Request &request, const HeaderList &extra_headers, const Canceller &canceller) override {
		const auto start = steady_clock::now();
		auto attempt = Try(request, extra_headers, canceller, start);
		attempt.took = std::chrono::duration_cast<milliseconds>(steady_clock::now() - start);
		if (!attempt.reusable) {
			client.reset();
		}
		return attempt;
	}

private:
	static Attempt Failed(Failure failure, std::string error) {
		Attempt a;
		a.failure = failure;
		a.error = std::move(error);
		return a;
	}
	static Attempt Over(bool stopped) {
		return stopped ? Failed(Failure::CANCELLED, "cancelled") : Failed(Failure::DEADLINE, "no answer in time");
	}

	Attempt Try(const Request &request, const HeaderList &extra_headers, const Canceller &canceller, TimePoint start) {
		const bool stopped = canceller.Stopped();
		if (stopped || start >= canceller.deadline) {
			return Over(stopped);
		}
		auto &config = shared->config;
		if (!shared->pinned.empty() && !origin.Secure()) {
			auto a = Failed(Failure::TLS, origin.host + " has no certificate over http, and one is pinned");
			a.distrusted = true;
			return a;
		}
		auto work = std::make_shared<Work>();
		// also for a used connection: it may turn out to be closed. Costs nothing then, unless it is.
		if (!client || !client->http->is_socket_open() || client->Unasked()) {
			auto names = shared->Names().Resolve(through_proxy ? config.proxy_host : host, canceller, start + config.connect_timeout);
			if (names.failure != Failure::NONE) {
				auto a = Failed(names.failure, names.error);
				a.timed_out = names.timed_out;
				return a;
			}
			names.addresses.resize(std::min(names.addresses.size(), kMostAddresses));
			addresses = std::move(names.addresses);
		}
		auto flight = std::make_shared<Flight>();
		work->flight = flight;
		work->config = &config;
		work->config_owner = shared;
		work->origin = origin;
		work->host = host;
		work->through_proxy = through_proxy;
		work->addresses = addresses;
		work->request = &request;
		work->has_sink = static_cast<bool>(request.sink);
		work->has_head = request.sink && request.on_head;
		work->has_source = static_cast<bool>(request.body_source);
		work->to_send = work->has_source ? request.body_source_bytes : request.body.size();
		work->max_body_bytes = request.max_body_bytes;
		Fill(work->message, request, extra_headers, *work);

		std::thread worker;
		try {
			worker = StartWorker([work, shared = shared, origin = origin, host = host, client = client]() mutable {
				try {
					// a new client reads the trust store the first time, which may take a while
					work->client = client ? std::move(client) : shared->MakeClient(origin, host);
					work->Run();
				} catch (std::exception &e) {
					work->flight->failure = Failure::CONNECT;
					work->flight->error = e.what();
				}
				auto flight = work->flight;
				std::lock_guard<std::mutex> guard(flight->lock);
				flight->done = true;
				flight->changed.notify_all();
			});
		} catch (std::system_error &) {
			return Failed(Failure::CONNECT, "no thread for the request");
		}
		return Wait(std::move(worker), *flight, work, canceller);
	}

	void Fill(lib::Request &m, const Request &request, const HeaderList &extra_headers, Work &work) const {
		m.method = request.method;
		m.path = request.target;
		if (!request.host.empty()) {
			m.headers.emplace("Host", request.host);
		}
		bool agent = false, accept = false, range = false, type = false;
		for (auto list : {&request.headers, &extra_headers}) {
			for (auto &h : *list) {
				const auto name = Lower(h.first);
				agent |= name == "user-agent";
				accept |= name == "accept-encoding";
				range |= name == "range";
				type |= name == "content-type";
				m.headers.emplace(h.first, h.second);
			}
		}
		if (!agent) {
			m.headers.emplace("User-Agent", shared->config.user_agent);
		}
		if (!accept) {
			m.headers.emplace("Accept-Encoding", range ? "identity" : "gzip");
		}
		if (!type && !request.content_type.empty()) {
			m.headers.emplace("Content-Type", request.content_type);
		}
		const bool httplib_says_it = m.method == "PUT" || m.method == "POST" || m.method == "PATCH";
		if (work.has_source && work.to_send == 0 && !httplib_says_it) {
			m.headers.emplace("Content-Length", "0");
		}
		m.headers.emplace(kOwnRequest, "1");
		work.decode = !range;
	}

	Attempt Wait(std::thread worker, Flight &flight, const std::shared_ptr<Work> &work, const Canceller &canceller) {
		std::exception_ptr interrupted;
		bool stopping = false, by_caller = false;
		TimePoint leave;
		std::unique_lock<std::mutex> guard(flight.lock);
		while (!flight.done && !flight.repeated && !flight.finished) {
			if (!stopping) {
				guard.unlock();
				try {
					by_caller = canceller.Stopped();
				} catch (...) {
					interrupted = std::current_exception();
				}
				guard.lock();
				stopping = by_caller || interrupted || steady_clock::now() >= canceller.deadline;
				if (stopping) {
					flight.stop = true;
					leave = steady_clock::now() + kGrace;
				}
			}
			if (flight.done || flight.repeated || flight.finished) {
				break;
			}
			flight.MakeRoom();
			if (stopping) {
				flight.socket.Shutdown(); // each time: a socket that is only about to connect is not impressed yet
				if (!flight.busy && steady_clock::now() >= leave) {
					break;
				}
			}
			flight.changed.wait_until(guard, std::min(steady_clock::now() + (stopping ? milliseconds(1) : kAsk),
			                                          stopping ? TimePoint::max() : canceller.deadline));
		}
		const bool done = flight.done;
		flight.abandoned = !done;
		if (!done) {
			flight.stop = true;
			flight.socket.Shutdown();
		}
		Attempt a;
		a.sent = flight.answered ? Sent::YES : flight.out ? Sent::MAYBE : Sent::NO;
		a.sink_touched = flight.sink_touched;
		a.opened = flight.opened;
		a.response = std::move(flight.response);
		const bool finished = flight.finished;
		const bool repeated = flight.repeated && !finished;
		const auto thrown = flight.thrown;
		guard.unlock();

		if (done) {
			worker.join();
			flight.socket.Close();
			client = std::move(work->client);
			a.failure = flight.failure;
			a.error = flight.error;
			a.distrusted = flight.distrusted;
			a.timed_out = flight.timed_out;
			a.reusable = flight.reusable && !stopping;
		} else {
			worker.detach();
			client.reset();
		}
		if (interrupted || thrown) {
			client.reset();
			std::rethrow_exception(interrupted ? interrupted : thrown);
		}
		if (repeated) {
			a.failure = Failure::RECEIVE;
			a.timed_out = false;
			a.error = origin.host + " closed the connection before it answered";
		} else if (stopping && !finished && (!done || a.failure != Failure::NONE)) {
			auto over = Over(by_caller);
			a.failure = over.failure;
			a.error = over.error;
		}
		return a;
	}

	std::shared_ptr<const HttplibTransport::Shared> shared;
	Origin origin;
	std::string host; // without brackets
	bool through_proxy;
	std::vector<std::string> addresses;
	std::shared_ptr<Client> client; // null until the first request, and after a failed one
};

HttplibTransport::HttplibTransport(TransportConfig config) : shared(std::make_shared<Shared>(std::move(config))) {
}

HttplibTransport::~HttplibTransport() = default;

std::unique_ptr<Connection> HttplibTransport::Open(const Origin &origin) {
	return std::unique_ptr<Connection>(new HttplibConnection(shared, origin));
}

std::string HttplibTransport::Identity(const Origin &origin) const {
	return shared->ThroughProxy(origin) ? shared->identity_with_proxy : shared->identity;
}

} // namespace http
} // namespace datazoo
