#pragma once
#include "datazoo/http/httplib_transport.hpp"
#include "site.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <catch2/generators/catch_generators_range.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <zlib.h>

#include <cstdio>
#include <cstdlib>

using namespace datazoo::http;
using site::Asked;
using site::Options;
using site::Peer;
using site::Site;
using std::chrono::milliseconds;
using std::chrono::steady_clock;

//! What is promised to users is 50 ms, and checked on Linux. Sanitizers make everything slower, and macOS and Windows are
//! tested on shared CI machines only.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__APPLE__) || defined(_WIN32)
constexpr int kPromptly = 400;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
constexpr int kPromptly = 400;
#else
constexpr int kPromptly = 50;
#endif
#else
constexpr int kPromptly = 50;
#endif

inline const site::Authority &Ca() {
	static site::Authority ca("test authority");
	return ca;
}
inline const site::Pem &ServerCert() {
	static const auto pem = Ca().Issue("localhost", "DNS:localhost,IP:127.0.0.1,IP:::1");
	return pem;
}
inline Options Tls() {
	Options o;
	o.tls = &ServerCert();
	return o;
}
//! Trusts the test's authority and finds every name on loopback.
inline TransportConfig Config() {
	TransportConfig c;
	c.ca_pem = Ca().Cert();
	c.connect_timeout = milliseconds(5000);
	c.read_timeout = milliseconds(5000);
	c.lookup = [](const std::string &) { return std::vector<std::string> {"127.0.0.1"}; };
	return c;
}
inline Request Get(const Site &s, const std::string &target = "/") {
	return Request::Make("GET", ParseUrl(s.Url(target)));
}
inline Canceller Within(int ms) {
	Canceller c;
	c.deadline = steady_clock::now() + milliseconds(ms);
	return c;
}
inline Attempt Send(Connection &c, const Request &r, const Canceller &canceller = Within(20000)) {
	return c.Send(r, {}, canceller);
}
//! One request on a connection of its own.
inline Attempt Once(const TransportConfig &config, const Request &r, const Canceller &canceller = Within(20000)) {
	HttplibTransport transport(config);
	return Send(*transport.Open(r.origin), r, canceller);
}
inline int Since(steady_clock::time_point start) {
	return static_cast<int>(std::chrono::duration_cast<milliseconds>(steady_clock::now() - start).count());
}

//! Says stop after a while and remembers when.
struct StopAfter {
	explicit StopAfter(int ms) : at(steady_clock::now() + milliseconds(ms)) {
		canceller.stopped = [this] { return steady_clock::now() >= at; };
	}
	//! From the moment of the stop, not from when it was noticed.
	int Late() const {
		return Since(at);
	}
	steady_clock::time_point at;
	Canceller canceller;
};

inline std::string Gzip(const std::string &data) {
	z_stream z = {};
	deflateInit2(&z, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY);
	std::string out(deflateBound(&z, static_cast<uLong>(data.size())) + 64, '\0');
	z.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data.data()));
	z.avail_in = static_cast<uInt>(data.size());
	z.next_out = reinterpret_cast<Bytef *>(&out[0]);
	z.avail_out = static_cast<uInt>(out.size());
	deflate(&z, Z_FINISH);
	out.resize(z.total_out);
	deflateEnd(&z);
	return out;
}
inline std::string Chunk(const std::string &data) {
	char size[32];
	snprintf(size, sizeof(size), "%zx\r\n", data.size());
	return size + data + "\r\n";
}
inline bool Contains(const std::string &text, const std::string &part) {
	return text.find(part) != std::string::npos;
}
