#include "common.hpp"

#include "datazoo/http/exchange.hpp"

namespace {
void Ok(Peer &p) {
	Asked asked;
	while (p.Next(asked)) {
		p.Answer(200, "", "ok");
	}
}
void CheckRefused(const TransportConfig &c, Site &s, const std::string &error) {
	auto r = Request::Make("POST", ParseUrl(s.Url()));
	r.body = "secret";
	auto a = Once(c, r);
	CHECK(a.failure == Failure::TLS);
	CHECK(a.distrusted);
	CHECK(a.sent == Sent::NO);
	CHECK(a.error == error);
	CHECK(s.requests == 0);
}
} // namespace

TEST_CASE("a server must prove who it is", "[http][transport][tls]") {
	SECTION("an unknown authority") {
		Site s(Tls(), Ok);
		auto c = Config();
		c.ca_pem = site::Authority("somebody else").Cert();
		CheckRefused(c, s, "the certificate of localhost is not trusted: unable to get local issuer certificate");
		c.ca_pem.clear(); // the system's store does not know the test either
		auto a = Once(c, Get(s));
		CHECK(a.failure == Failure::TLS);
		CHECK(a.sent == Sent::NO);
		c.verify_server = false;
		CHECK(Once(c, Get(s)).Answered());
	}
	SECTION("another name") {
		const auto pem = Ca().Issue("other.example", "DNS:other.example,IP:127.0.0.2");
		auto o = Options();
		o.tls = &pem;
		Site s(o, Ok);
		CheckRefused(Config(), s, "the certificate is not for localhost");
		auto a = Once(Config(), Request::Make("GET", ParseUrl(s.Url("/", "127.0.0.1"))));
		CHECK(a.failure == Failure::TLS);
		CHECK(a.error == "the certificate is not for 127.0.0.1");
	}
	SECTION("the common name does not count when there are names") {
		const auto pem = Ca().Issue("localhost", "DNS:other.example");
		auto o = Options();
		o.tls = &pem;
		Site s(o, Ok);
		CheckRefused(Config(), s, "the certificate is not for localhost");
	}
	SECTION("through an intermediate authority") {
		const auto pem = Ca().IssueThrough("localhost", "DNS:localhost");
		auto o = Options();
		o.tls = &pem;
		Site s(o, Ok);
		CHECK(Once(Config(), Get(s)).Answered());
	}
}

namespace {
Options With(const site::Pem &pem) {
	Options o;
	o.tls = &pem;
	return o;
}
//! Trusts nothing but this certificate.
TransportConfig Pinned(const std::string &cert) {
	auto c = Config();
	c.ca_pem.clear();
	c.pinned_cert_pem = cert;
	return c;
}
const char *const kNotPinned = "the certificate of localhost is not trusted: it is not the pinned one";
} // namespace

TEST_CASE("a pinned certificate is accepted whatever it says", "[http][transport][tls][pin]") {
	SECTION("another name") {
		const auto pem = Ca().Issue("other.example", "DNS:other.example");
		Site s(With(pem), Ok);
		CHECK_FALSE(Once(Config(), Get(s)).Answered()); // the authority alone does not make up for the name
		for (auto host : {"localhost", "127.0.0.1"}) {
			auto a = Once(Pinned(pem.cert), Request::Make("GET", ParseUrl(s.Url("/", host))));
			INFO(a.error);
			CHECK(a.response.body == "ok");
		}
	}
	SECTION("expired") {
		const auto pem = Ca().Issue("localhost", "DNS:localhost", nullptr, -60);
		Site s(With(pem), Ok);
		CheckRefused(Config(), s, "the certificate of localhost is not trusted: certificate has expired");
		CHECK(Once(Pinned(pem.cert), Get(s)).Answered());
	}
	SECTION("sent with the certificate of its authority") {
		const auto pem = Ca().IssueThrough("localhost", "DNS:localhost");
		Site s(With(pem), Ok);
		CHECK(Once(Pinned(pem.cert.substr(0, pem.cert.find("-----BEGIN", 1))), Get(s)).Answered());
	}
	SECTION("in a file with its key") {
		Site s(Tls(), Ok);
		CHECK(Once(Pinned(ServerCert().key + ServerCert().cert), Get(s)).Answered());
	}
}

TEST_CASE("every certificate but the pinned one is refused", "[http][transport][tls][pin]") {
	const auto &pinned = ServerCert();
	const auto names = "DNS:localhost,IP:127.0.0.1,IP:::1";
	auto config = Pinned(pinned.cert);
	config.ca_pem = GENERATE(as<std::string> {}, "", Ca().Cert()); // the authority of all of them does not help
	config.verify_server = GENERATE(true, false);                  // and nothing turns the check off
	SECTION("the same name and authority") {
		const auto other = Ca().Issue("localhost", names);
		Site s(With(other), Ok);
		CheckRefused(config, s, kNotPinned);
		CHECK(Once(Config(), Get(s)).Answered()); // as good as the pinned one otherwise
	}
	SECTION("the same key, too") {
		const auto other = Ca().Issue("localhost", names, &pinned);
		REQUIRE(other.key == pinned.key);
		Site s(With(other), Ok);
		CheckRefused(config, s, kNotPinned);
		CHECK(Once(Config(), Get(s)).Answered()); // as good as the pinned one otherwise
	}
	SECTION("issued by the pinned one") {
		const site::Authority self("localhost");
		const auto other = self.Issue("localhost", names);
		Site s(With(other), Ok);
		config.pinned_cert_pem = self.Cert();
		CheckRefused(config, s, kNotPinned);
	}
	SECTION("sent with the pinned one behind it") {
		auto other = Ca().Issue("localhost", names);
		other.cert += pinned.cert;
		Site s(With(other), Ok);
		CheckRefused(config, s, kNotPinned);
	}
	SECTION("none at all") {
		Site s(Options(), Ok);
		CheckRefused(config, s, "localhost has no certificate over http, and one is pinned");
	}
}

TEST_CASE("a pinned certificate does not allow an old TLS version", "[http][transport][tls][pin]") {
	auto o = Tls();
	o.newest_tls = TLS1_1_VERSION;
	Site s(o, Ok);
	auto a = Once(Pinned(ServerCert().cert), Get(s));
	CHECK(a.failure == Failure::TLS);
	CHECK_FALSE(a.distrusted);
	CHECK(a.error == "no secure connection to localhost: the TLS handshake failed");
}

TEST_CASE("each new connection is compared with the pinned certificate", "[http][transport][tls][pin]") {
	const auto other = Ca().Issue("localhost", "DNS:localhost");
	SSL_CTX *context = nullptr;
	std::atomic<int> resumed {0};
	Options o;
	o.newest_tls = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
	Site s(o, [&](Peer &p) {
		if (p.site.connections == 3) { // the site keeps its session tickets and gets another certificate
			auto bio = BIO_new_mem_buf(other.cert.data(), static_cast<int>(other.cert.size()));
			auto cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
			BIO_free(bio);
			bio = BIO_new_mem_buf(other.key.data(), static_cast<int>(other.key.size()));
			auto key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
			BIO_free(bio);
			SSL_CTX_use_certificate(context, cert);
			SSL_CTX_use_PrivateKey(context, key);
			X509_free(cert);
			EVP_PKEY_free(key);
		}
		Asked asked;
		if (p.StartTls(context) && p.Next(asked)) {
			resumed += SSL_session_reused(p.ssl);
			p.Answer(200, "", "ok"); // and closes
		}
	});
	context = s.Context(ServerCert());
	HttplibTransport t(Pinned(ServerCert().cert));
	const auto request = Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(s.port) + "/"));
	auto c = t.Open(request.origin);
	CHECK(Send(*c, request).Answered());
	std::this_thread::sleep_for(milliseconds(100)); // for the end of the connection to arrive
	CHECK(Send(*c, request).Answered());
	std::this_thread::sleep_for(milliseconds(100));
	for (int i = 0; i < 2; i++) {
		auto a = Send(*c, request);
		CHECK(a.distrusted);
		CHECK(a.sent == Sent::NO);
		CHECK(a.error == kNotPinned);
		c = t.Open(request.origin);
	}
	CHECK(s.connections == 4);
	CHECK(s.requests == 2);
	CHECK(resumed == 0);
	SSL_CTX_free(context);
}

TEST_CASE("pinned and other connections do not share the pool", "[http][transport][tls][pin][exchange]") {
	const auto pem = Ca().Issue("localhost", "DNS:localhost"), other = Ca().Issue("localhost", "DNS:localhost");
	Site s(With(pem), Ok);
	auto unverified = Config();
	unverified.verify_server = false;
	HttplibTransport normal(Config()), none(unverified), right(Pinned(pem.cert)), wrong(Pinned(other.cert));
	ConnectionPool pool;
	SharedGovernor governor;
	auto run = [&](Transport &t) { return Exchange({t, pool, governor, Clock::System()}, Get(s), Within(20000)).Run().attempt; };
	int connections = 0;
	for (auto t : {&normal, &none, &right}) {
		CHECK(run(*t).Answered());
		CHECK(s.connections == ++connections);
		CHECK(run(*t).Answered());
		CHECK(s.connections == connections); // its own idle one
	}
	CHECK(pool.Idle() == 3);
	CHECK(run(wrong).error == kNotPinned);
	CHECK(s.requests == 6);
}

TEST_CASE("the pinned certificate counts behind a proxy", "[http][transport][tls][pin][proxy]") {
	const auto pem = Ca().Issue("other.example", "DNS:other.example"), other = Ca().Issue("localhost", "DNS:localhost");
	SSL_CTX *inner = nullptr;
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked) && p.Write("HTTP/1.1 200 Connection established\r\n\r\n") && p.StartTls(inner)) {
			Ok(p);
		}
	});
	inner = s.Context(pem);
	auto c = Pinned(pem.cert);
	c.proxy_host = "proxy.example";
	c.proxy_port = s.port;
	const auto request = Request::Make("GET", ParseUrl("https://localhost/"));
	CHECK(Once(c, request).Answered());
	c.pinned_cert_pem = other.cert;
	CHECK(Once(c, request).error == kNotPinned);
	SSL_CTX_free(inner);
}

TEST_CASE("TLS 1.2 or newer", "[http][transport][tls]") {
	auto o = Tls();
	o.newest_tls = TLS1_2_VERSION;
	Site twelve(o, Ok);
	CHECK(Once(Config(), Get(twelve)).Answered());
	o.newest_tls = TLS1_1_VERSION;
	Site eleven(o, Ok);
	auto a = Once(Config(), Get(eleven));
	CHECK(a.failure == Failure::TLS);
	CHECK_FALSE(a.distrusted);
	CHECK(a.sent == Sent::NO);
	CHECK(a.error == "no secure connection to localhost: the TLS handshake failed");
}

TEST_CASE("a client certificate", "[http][transport][tls]") {
	std::string name;
	auto o = Tls();
	o.client_ca = &Ca();
	o.newest_tls = GENERATE(TLS1_2_VERSION, TLS1_3_VERSION);
	Site s(o, [&](Peer &p) {
		name = p.ClientName();
		Ok(p);
	});
	auto c = Config();
	CHECK(!Once(c, Get(s)).Answered());
	const auto pem = GENERATE(false, true) ? Ca().Issue("robot", "") : Ca().IssueThrough("robot", "");
	c.client_cert_pem = pem.cert;
	c.client_key_pem = pem.key;
	auto a = Once(c, Get(s));
	INFO(a.error);
	CHECK(a.Answered());
	CHECK(name == "robot");
}

TEST_CASE("certificates that cannot be used are refused when the transport is made", "[http][transport][tls]") {
	const auto one = Ca().Issue("one", ""), two = Ca().Issue("two", "");
	auto c = Config();
	c.ca_pem = "not a certificate";
	CHECK_THROWS_WITH(HttplibTransport(c), "the CA file holds no certificate");
	c = Config();
	c.client_cert_pem = "x";
	c.client_key_pem = one.key;
	CHECK_THROWS_WITH(HttplibTransport(c), "the client certificate cannot be read");
	c.client_cert_pem = one.cert;
	c.client_key_pem = "x";
	CHECK_THROWS_WITH(HttplibTransport(c), "the client key cannot be read (it must be PEM and not encrypted)");
	c.client_key_pem = two.key;
	CHECK_THROWS_WITH(HttplibTransport(c), "the client key does not belong to the client certificate");
	c.client_key_pem.clear();
	CHECK_THROWS_WITH(HttplibTransport(c), "a client certificate needs a key and a key needs a certificate");
	c = Config();
	c.pinned_cert_pem = "";
	CHECK_THROWS_WITH(HttplibTransport(c), "the pinned certificate is empty");
	const auto half = one.cert.substr(0, one.cert.size() / 2);
	for (auto &text : {std::string("not a certificate"), one.key, half, one.cert + half}) {
		c.pinned_cert_pem = text;
		CHECK_THROWS_WITH(HttplibTransport(c), "the pinned certificate cannot be read (it must be PEM)");
	}
	for (auto &text : {one.cert + two.cert, one.cert + one.cert, Ca().IssueThrough("one", "").cert}) {
		c.pinned_cert_pem = text;
		CHECK_THROWS_WITH(HttplibTransport(c), "the pinned certificate must be a single one, and there are several");
	}
	c.pinned_cert_pem = "a comment\n" + one.cert + "\n";
	CHECK_NOTHROW(HttplibTransport(c));
}

TEST_CASE("Identity covers everything that decides who talks to whom", "[http][transport]") {
	const Origin o {"https", "a.example", 443};
	auto id = [&](const TransportConfig &c, const Origin &origin) { return HttplibTransport(c).Identity(origin); };
	auto c = Config();
	const auto plain = id(c, o);
	CHECK(plain == id(c, o));
	std::vector<std::string> all {plain};
	const auto one = Ca().Issue("one", "");
	auto changed = [&](TransportConfig d) {
		const auto now = id(d, o);
		for (auto &before : all) {
			CHECK(now != before);
		}
		CHECK(!Contains(now, "hidden"));
		all.push_back(now);
	};
	auto d = c;
	d.ca_pem.clear();
	changed(d);
	d = c;
	d.verify_server = false;
	changed(d);
	d = c;
	d.client_cert_pem = one.cert;
	d.client_key_pem = one.key;
	changed(d);
	d = c;
	d.proxy_host = "proxy";
	d.proxy_port = 80;
	changed(d);
	d.proxy_user = "u";
	d.proxy_password = "hidden";
	changed(d);
	const auto two = Ca().Issue("one", "", &one);
	for (auto &pinned : {one, two}) {
		auto e = c;
		e.pinned_cert_pem = pinned.cert;
		changed(e);
		e.verify_server = false;
		changed(e);
		e = d;
		e.pinned_cert_pem = pinned.cert;
		changed(e); // through the proxy
	}
	d.no_proxy = {"a.example"};
	CHECK(id(d, o) == plain); // not through the proxy: as if there were none
}

TEST_CASE("https through a proxy", "[http][transport][proxy]") {
	Asked inside;
	const auto &pem = ServerCert();
	SSL_CTX *inner = nullptr;
	std::string connect_line, connect_headers;
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (!p.Next(asked)) {
			return;
		}
		connect_line = asked.line;
		connect_headers = asked.headers;
		p.Write("HTTP/1.1 200 Connection established\r\n\r\n");
		if (p.StartTls(inner)) {
			while (p.Next(inside)) {
				p.Answer(200, "", "ok");
			}
		}
	});
	inner = s.Context(pem);
	auto c = Config();
	std::string looked_up;
	c.lookup = [&](const std::string &host) {
		looked_up += host + " ";
		return std::vector<std::string> {"127.0.0.1"};
	};
	c.proxy_host = "proxy.example";
	c.proxy_port = s.port;
	c.proxy_user = "user";
	c.proxy_password = GENERATE("", "pass");
	HttplibTransport t(c);
	auto r = Request::Make("GET", ParseUrl("https://localhost/x"));
	auto connection = t.Open(r.origin);
	auto a = Send(*connection, r);
	INFO(a.error);
	CHECK(a.response.body == "ok");
	CHECK(a.reusable);
	CHECK(connect_line == "CONNECT localhost:443 HTTP/1.1");
	CHECK(Contains(connect_headers, std::string("Proxy-Authorization: Basic ") + (c.proxy_password.empty() ? "dXNlcjo=" : "dXNlcjpwYXNz") + "\r\n"));
	CHECK(inside.line == "GET /x HTTP/1.1");
	CHECK(inside.Has("Host: localhost"));
	CHECK(!inside.Mentions("Proxy-"));
	CHECK(looked_up == "proxy.example "); // the proxy finds the other one
	CHECK(Send(*connection, r).response.body == "ok");
	CHECK(s.connections == 1);
	connection.reset();
	SSL_CTX_free(inner);
}

TEST_CASE("http through a proxy", "[http][transport][proxy]") {
	Asked asked;
	Site s(Options(), [&](Peer &p) {
		while (p.Next(asked)) {
			p.Answer(200, "", "ok");
		}
	});
	auto c = Config();
	c.proxy_host = "proxy.example";
	c.proxy_port = s.port;
	c.proxy_user = "user";
	c.proxy_password = "pass";
	auto r = Request::Make("GET", ParseUrl("http://site.example/a%2Fb?x=%7e"));
	CHECK(Once(c, r).response.body == "ok");
	CHECK(asked.line == "GET http://site.example/a%2Fb?x=%7e HTTP/1.1");
	CHECK(asked.Has("Host: site.example"));
	CHECK(asked.Has("Proxy-Authorization: Basic dXNlcjpwYXNz"));
}

TEST_CASE("a proxy that refuses is not the site's answer", "[http][transport][proxy]") {
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Answer(407, "Proxy-Authenticate: Basic\r\n", "log in");
		}
	});
	auto c = Config();
	c.proxy_host = "proxy.example";
	c.proxy_port = s.port;
	auto a = Once(c, Request::Make("GET", ParseUrl("https://localhost/")));
	CHECK(a.failure == Failure::CONNECT);
	CHECK(a.sent == Sent::NO);
	CHECK(a.response.status == 0);
	CHECK(a.error == "the proxy proxy.example refused to connect to localhost:443 (status 407)");
}

TEST_CASE("no_proxy", "[http][transport][proxy]") {
	struct Case {
		const char *entry, *url;
		bool direct;
	};
	const auto k = GENERATE(from_range(std::vector<Case> {
	    {"*", "https://a.example/", true},
	    {"example", "https://a.example/", true},
	    {".a.example", "https://a.example/", true},
	    {"A.Example", "https://a.example/", true},
	    {" a.example ", "https://a.example/", true},
	    {"b.example", "https://bb.example/", false},
	    {"a.example:443", "https://a.example/", true},
	    {"a.example:444", "https://a.example/", false},
	    {"10.0.0.0/8", "https://10.1.2.3/", true},
	    {"10.0.0.0/8", "https://11.1.2.3/", false},
	    {"::1", "https://[::1]/", true},
	    {"[::1]:443", "https://[::1]/", true},
	    {"[::1]:444", "https://[::1]/", false},
	    {"", "https://a.example/", false},
	    {"a.example:x", "https://a.example/", false},
	}));
	auto c = Config();
	const auto origin = ParseUrl(k.url).origin;
	const auto direct = HttplibTransport(c).Identity(origin);
	c.proxy_host = "proxy.example";
	c.proxy_port = 80;
	c.no_proxy = {"unrelated.example", std::string(k.entry)};
	INFO(k.entry << " " << k.url);
	CHECK((HttplibTransport(c).Identity(origin) == direct) == k.direct);
}
