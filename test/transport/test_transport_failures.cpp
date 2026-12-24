#include "common.hpp"

#include "datazoo/http/exchange.hpp"

#include <future>

namespace {
const char *kPhases[] = {"dns", "connect", "tls", "proxy", "headers", "body", "upload"};

#ifdef __linux__
//! A listener whose queue is full: connecting to it hangs. How to do that differs between systems.
struct FullListener {
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	int port = 0;
	std::vector<int> filling;
	FullListener() {
		sockaddr_in at = {};
		at.sin_family = AF_INET;
		at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t length = sizeof(at);
		if (bind(listener, reinterpret_cast<sockaddr *>(&at), length) != 0 || listen(listener, 0) != 0) {
			throw std::runtime_error("cannot listen");
		}
		getsockname(listener, reinterpret_cast<sockaddr *>(&at), &length);
		port = ntohs(at.sin_port);
		for (int i = 0; i < 4; i++) {
			filling.push_back(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0));
			(void)!connect(filling.back(), reinterpret_cast<sockaddr *>(&at), length);
		}
		std::this_thread::sleep_for(milliseconds(50));
	}
	~FullListener() {
		for (auto s : filling) {
			close(s);
		}
		close(listener);
	}
};
#endif

//! A request that hangs in the given phase, and what must be true of it when it ends.
struct Hanging {
	std::unique_ptr<Site> s;
#ifdef __linux__
	std::unique_ptr<FullListener> full;
#endif
	TransportConfig config = Config();
	Request request;
	Sent sent = Sent::NO;

	explicit Hanging(const std::string &phase) {
		auto stall = [](Peer &p) { p.Stall(); };
		auto after_request = [phase](Peer &p) {
			Asked asked;
			if (phase != "upload" && p.Next(asked) && phase == "body") {
				p.Write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf");
			}
			p.Stall();
		};
		const bool early = phase == "dns" || phase == "connect" || phase == "tls" || phase == "proxy";
		s.reset(early ? new Site(Options(), stall) : new Site(Tls(), after_request));
		request = Request::Make(phase == "upload" ? "POST" : "GET", ParseUrl("https://localhost:" + std::to_string(s->port) + "/"));
		if (phase == "dns") {
			config.lookup = [](const std::string &) {
				std::this_thread::sleep_for(std::chrono::seconds(2));
				return std::vector<std::string> {"127.0.0.1"};
			};
		} else if (phase == "connect") {
#ifdef __linux__
			full.reset(new FullListener());
			request.origin.port = full->port;
#endif
		} else if (phase == "proxy") {
			config.proxy_host = "proxy.example";
			config.proxy_port = s->port;
		} else if (phase == "headers") {
			sent = Sent::MAYBE;
		} else if (phase == "body") {
			sent = Sent::YES;
		} else if (phase == "upload") {
			sent = Sent::MAYBE;
			request.body.assign(50000000, 'x');
		}
	}
	static bool Possible(const std::string &phase) {
#ifdef __linux__
		(void)phase;
		return true;
#else
		return phase != "connect";
#endif
	}
};
} // namespace

TEST_CASE("cancelling takes effect at once in every phase", "[http][transport][cancel]") {
	const std::string phase = GENERATE(from_range(std::begin(kPhases), std::end(kPhases)));
	if (!Hanging::Possible(phase)) {
		SKIP("no way to make a connection hang on this system");
	}
	Hanging h(phase);
	INFO(phase);
	HttplibTransport t(h.config);
	auto c = t.Open(h.request.origin);
	SECTION("stopped") {
		StopAfter stop(300);
		auto a = Send(*c, h.request, stop.canceller);
		c.reset();
		const auto late = stop.Late();
		CHECK(late < kPromptly);
		CHECK(a.failure == Failure::CANCELLED);
		CHECK(a.sent == h.sent);
		CHECK(!a.reusable);
		if (getenv("SHOW_CANCEL_TIMES")) {
			printf("cancelled in %s after %d ms\n", phase.c_str(), late);
		}
	}
	SECTION("deadline of a write, which has no stop flag") {
		const auto start = steady_clock::now();
		auto a = Send(*c, h.request, Within(300));
		c.reset();
		CHECK(Since(start) < 300 + kPromptly);
		CHECK(a.failure == Failure::DEADLINE);
		CHECK(a.sent == h.sent);
		CHECK(a.took.count() >= 295);
	}
}

TEST_CASE("a write that may be left ends at once, and says that the server may have acted", "[http][transport][cancel]") {
	Hanging h("headers");
	h.request.method = "POST";
	h.request.body = "{}";
	h.request.repeat = Repeat::NOT_PROCESSED_ONLY;
	h.request.leave_when_stopped = true;
	HttplibTransport t(h.config);
	ConnectionPool pool;
	SharedGovernor governor;
	const auto run = [&](const Canceller &canceller) {
		return Exchange({t, pool, governor, Clock::System()}, h.request, canceller).Run();
	};
	SECTION("stopped") {
		StopAfter stop(300);
		auto o = run(stop.canceller);
		CHECK(stop.Late() < kPromptly);
		CHECK(o.attempt.failure == Failure::CANCELLED);
		CHECK(o.attempt.sent == Sent::MAYBE);
		CHECK(o.attempts == 1);
	}
	SECTION("deadline") {
		const auto start = steady_clock::now();
		auto o = run(Within(300));
		CHECK(Since(start) < 300 + kPromptly);
		CHECK(o.attempt.failure == Failure::DEADLINE);
		CHECK(o.attempt.sent == Sent::MAYBE);
		CHECK(o.attempts == 1);
	}
}

TEST_CASE("a connection can be used again after a cancel", "[http][transport][cancel]") {
	std::atomic<bool> slow {true};
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			if (slow.exchange(false)) {
				p.Stall();
			}
			p.Answer(200, "", "ok");
		}
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	StopAfter stop(100);
	CHECK(Send(*c, Get(s), stop.canceller).failure == Failure::CANCELLED);
	CHECK(Send(*c, Get(s)).response.body == "ok");
}

TEST_CASE("nothing starts when it is already over", "[http][transport][cancel]") {
	Site s(Options(), [&](Peer &) {});
	Canceller over;
	over.stopped = [] { return true; };
	auto a = Once(Config(), Get(s), over);
	CHECK(a.failure == Failure::CANCELLED);
	CHECK(a.sent == Sent::NO);
	a = Once(Config(), Get(s), Within(-1));
	CHECK(a.failure == Failure::DEADLINE);
	CHECK(a.sent == Sent::NO);
	CHECK(s.connections == 0);
}

TEST_CASE("what the stop flag throws reaches the caller, after the request has ended", "[http][transport][cancel]") {
	Hanging h("headers");
	const auto start = steady_clock::now();
	Canceller c;
	c.stopped = [&]() -> bool {
		if (Since(start) > 100) {
			throw std::runtime_error("interrupted");
		}
		return false;
	};
	CHECK_THROWS_WITH(Once(h.config, h.request, c), "interrupted");
	CHECK(Since(start) < 100 + kPromptly);
}

TEST_CASE("a sink is never called after Send has returned", "[http][transport][cancel]") {
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write("HTTP/1.1 200 OK\r\n\r\n");
			while (p.Write(std::string(1000, 'x'))) {
			}
		}
	});
	for (int i = 0; i < 50; i++) {
		std::atomic<bool> over {false}, late {false};
		auto r = Get(s);
		r.sink = [&](const char *, size_t) {
			late = late || over;
			std::this_thread::sleep_for(std::chrono::microseconds(200));
			late = late || over;
			return true;
		};
		StopAfter stop(5 + i % 7);
		Once(Config(), r, stop.canceller);
		over = true;
		std::this_thread::sleep_for(milliseconds(2));
		REQUIRE(!late);
	}
}

TEST_CASE("closing never waits for the peer", "[http][transport]") {
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		p.Next(asked);
		p.Answer(200);
		p.Stall(); // reads nothing, says nothing
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	REQUIRE(Send(*c, Get(s)).reusable);
	const auto start = steady_clock::now();
	c.reset();
	CHECK(Since(start) < kPromptly);
}

TEST_CASE("time-outs", "[http][transport]") {
	const std::string phase = GENERATE(from_range(std::begin(kPhases), std::end(kPhases)));
	if (!Hanging::Possible(phase)) {
		SKIP("no way to make a connection hang on this system");
	}
	Hanging h(phase);
	h.config.connect_timeout = milliseconds(200);
	h.config.read_timeout = milliseconds(200);
	const auto start = steady_clock::now();
	auto a = Once(h.config, h.request);
	INFO(phase << ": " << a.error);
	CHECK(a.failure == (phase == "dns"                           ? Failure::RESOLVE
	                    : phase == "connect" || phase == "proxy" ? Failure::CONNECT
	                    : phase == "tls"                         ? Failure::TLS
	                    : phase == "upload"                      ? Failure::SEND
	                                                             : Failure::RECEIVE));
	CHECK(a.sent == h.sent);
	CHECK(a.timed_out);
	if (phase != "proxy") {
		CHECK(Contains(a.error, "in time"));
	}
	CHECK(Since(start) >= 195);
	CHECK(Since(start) < 1500);
}

TEST_CASE("a request is never repeated behind the caller's back", "[http][transport]") {
	std::atomic<int> requests {0};
	auto o = Tls();
	o.newest_tls = TLS1_2_VERSION; // 1.3 sends session tickets first, which hide the end from httplib most of the time
	Site s(o, [&](Peer &p) {
		Asked asked;
		if (p.Next(asked, false)) {
			requests++;
			std::this_thread::sleep_for(milliseconds(20));
			SSL_shutdown(p.ssl); // the client learns it right after it has written the rest
			p.Read();
		}
	});
	auto r = Request::Make("POST", ParseUrl(s.Url()));
	r.body_source_bytes = 7;
	r.body_source = [](uint64_t, char *data, size_t) {
		std::this_thread::sleep_for(milliseconds(100)); // so that it is there when the request has been written
		memcpy(data, "pay 100", 7);
		return size_t(7);
	};
	const auto start = steady_clock::now();
	auto a = Once(Config(), r);
	CHECK(Since(start) < 2000);
	CHECK(requests == 1);
	CHECK(a.failure == Failure::RECEIVE);
	CHECK(a.sent == Sent::MAYBE);
	CHECK(a.error == "localhost closed the connection before it answered");
}

TEST_CASE("how far a failed request got", "[http][transport]") {
	SECTION("no such host") {
		auto c = Config();
		c.lookup = [](const std::string &) -> std::vector<std::string> { throw std::runtime_error("no such host"); };
		auto a = Once(c, Request::Make("GET", ParseUrl("https://nowhere.example/")));
		CHECK(a.failure == Failure::RESOLVE);
		CHECK(!a.timed_out);
		CHECK(a.sent == Sent::NO);
		CHECK(a.error == "cannot find the host nowhere.example: no such host");
	}
	SECTION("nobody listens") {
		int port;
		{
			Site s(Options(), [](Peer &) {});
			port = s.port;
		}
		auto a = Once(Config(), Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(port) + "/")));
		CHECK(a.failure == Failure::CONNECT);
		CHECK(!a.timed_out);
		CHECK(a.sent == Sent::NO);
		CHECK(a.error == "cannot connect to localhost:" + std::to_string(port));
	}
	SECTION("closed before an answer") {
		Site s(Options(), [](Peer &p) {
			Asked asked;
			p.Next(asked);
		});
		auto a = Once(Config(), Get(s));
		CHECK(a.failure == Failure::RECEIVE);
		CHECK(!a.timed_out);
		CHECK(a.sent == Sent::MAYBE);
		CHECK(a.response.status == 0);
	}
	SECTION("closed during an upload") {
		Site s(Tls(), [](Peer &p) {
			Asked asked;
			p.Next(asked, false);
			p.Reset();
		});
		auto r = Request::Make("POST", ParseUrl(s.Url()));
		r.body.assign(50000000, 'x');
		auto a = Once(Config(), r);
		CHECK(a.failure == Failure::SEND);
		CHECK(!a.timed_out);
		CHECK(a.sent == Sent::MAYBE);
	}
	SECTION("answered during an upload, but not to the end") {
		Site s(Options(), [](Peer &p) {
			Asked asked;
			p.Next(asked, false);
			p.Write("HTTP/1.1 413 Text\r\nContent-Length: 100\r\n\r\ntoo m");
			std::this_thread::sleep_for(milliseconds(100));
		});
		auto r = Request::Make("POST", ParseUrl(s.Url()));
		r.body.assign(50000000, 'x');
		auto a = Once(Config(), r);
		CHECK(a.failure == Failure::SEND);
		CHECK(!a.timed_out);
#ifdef _WIN32
		if (a.error.find("413") == std::string::npos) { // Windows drops an answer that nobody has read when the site resets the connection
			return;
		}
#endif
		CHECK(a.sent == Sent::MAYBE);
		CHECK(a.response.status == 0);
		CHECK(a.response.body.empty());
		CHECK(a.error == "localhost answered with status 413 before it had the whole request, and the answer ends in the middle");
	}
	SECTION("not HTTP") {
		Site s(Options(), [](Peer &p) {
			Asked asked;
			p.Next(asked);
			p.Write("SSH-2.0-OpenSSH\r\n");
		});
		auto a = Once(Config(), Get(s));
		CHECK(a.failure == Failure::RECEIVE);
		CHECK(!a.timed_out);
		CHECK(a.sent == Sent::MAYBE);
	}
}

TEST_CASE("an answer to an upload that the site did not want to the end", "[http][transport]") {
	const bool tls = GENERATE(false, true);
	const bool chunked = GENERATE(false, true);
	const int wait = GENERATE(0, 300);
	INFO((tls ? "TLS" : "plain") << (chunked ? ", chunked" : "") << ", closed after " << wait << " ms");
	Site s(tls ? Tls() : Options(), [&](Peer &p) {
		Asked asked;
		p.Next(asked, false);
		if (chunked) {
			p.Write("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 413 Text\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntoo \r\n4\r\nmuch\r\n0\r\n\r\n");
		} else {
			p.Answer(413, "X-Limit: 5\r\n", "too much");
		}
		std::this_thread::sleep_for(milliseconds(wait));
	});
	auto r = Request::Make("POST", ParseUrl(s.Url()));
	r.body.assign(50000000, 'x');
	auto a = Once(Config(), r);
#ifdef _WIN32
	if (a.sent == Sent::MAYBE) { // Windows drops an answer that nobody has read when the site resets the connection
		return;
	}
#endif
	INFO(a.error);
	CHECK(a.Answered());
	CHECK(a.sent == Sent::YES);
	CHECK(a.response.status == 413);
	CHECK(a.response.body == "too much");
	CHECK(a.response.Header("x-limit") == (chunked ? "" : "5"));
	CHECK(!a.reusable);
	CHECK(a.took < milliseconds(1500));
	CHECK(s.requests == 1);
}

TEST_CASE("an answer that does not refuse the upload does not end it", "[http][transport]") {
	const bool tls = GENERATE(false, true);
	const std::string early = GENERATE("HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
	INFO((tls ? "TLS " : "plain ") << early);
	size_t got = 0;
	{
		Site s(tls ? Tls() : Options(), [&](Peer &p) {
			Asked asked;
			p.Next(asked, false);
			got = p.buffer.size();
			p.Write(early);
			while (got < 20000000) {
				const auto more = p.Read();
				if (more.empty()) {
					return;
				}
				got += more.size();
			}
			p.Write(early.find("200") == std::string::npos ? "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone" : "done");
		});
		auto r = Request::Make("POST", ParseUrl(s.Url()));
		r.body.assign(20000000, 'x');
		auto a = Once(Config(), r);
		INFO(a.error);
		CHECK(a.response.status == 200);
		CHECK(a.response.body == "done");
	}
	CHECK(got == 20000000);
}

TEST_CASE("the next address is tried when one does not connect", "[http][transport]") {
	std::vector<std::string> addresses;
	std::unique_ptr<Site> s;
	auto serve = [](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Answer(200, "", "ok");
		}
	};
	SECTION("IPv6 refuses, IPv4 answers") {
		addresses = {"::1", "127.0.0.1"};
		s.reset(new Site(Tls(), serve));
	}
	SECTION("IPv4 refuses, IPv6 answers") {
		addresses = {"127.0.0.1", "::1"};
		auto o = Tls();
		o.address = "::1";
		try {
			s.reset(new Site(o, serve));
		} catch (std::runtime_error &) {
			SKIP("no IPv6 here");
		}
	}
	auto c = Config();
	c.lookup = [=](const std::string &) { return addresses; };
	auto a = Once(c, Get(*s));
	INFO(a.error);
	CHECK(a.response.body == "ok");
}

#ifdef __linux__
TEST_CASE("an address that hangs does not use up the time of the next one", "[http][transport]") {
	FullListener full;
	auto c = Config();
	c.connect_timeout = milliseconds(1000);
	c.lookup = [](const std::string &) { return std::vector<std::string> {"127.0.0.1", "::1"}; };
	const auto start = steady_clock::now();
	auto a = Once(c, Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(full.port) + "/")));
	CHECK(a.failure == Failure::CONNECT);
	CHECK(Since(start) >= 400);
	CHECK(Since(start) < 1300);
}
#endif

TEST_CASE("an address as host", "[http][transport]") {
	Asked asked;
	auto o = Tls();
	const std::string host = GENERATE("127.0.0.1", "[::1]");
	o.address = host[0] == '[' ? "::1" : "127.0.0.1";
	std::unique_ptr<Site> s;
	try {
		s.reset(new Site(o, [&](Peer &p) {
			if (p.Next(asked)) {
				p.Answer(200, "", "ok");
			}
		}));
	} catch (std::runtime_error &) {
		SKIP("no IPv6 here");
	}
	auto c = Config();
	c.lookup = [](const std::string &) -> std::vector<std::string> { throw std::runtime_error("asked"); };
	auto a = Once(c, Request::Make("GET", ParseUrl(s->Url("/", host))));
	INFO(a.error);
	CHECK(a.response.body == "ok");
	CHECK(asked.Has("Host: " + host + ":" + std::to_string(s->port)));
}

TEST_CASE("many at once, some cancelled", "[http][transport][cancel]") {
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			p.Answer(200, "", std::string(5000, 'x'));
		}
	});
	HttplibTransport t(Config());
	ConnectionPool pool;
	std::vector<std::future<int>> workers;
	for (int w = 0; w < 8; w++) {
		workers.push_back(std::async(std::launch::async, [&, w] {
			int wrong = 0;
			for (int i = 0; i < 40; i++) {
				auto lease = pool.Take("k", steady_clock::now());
				if (!lease.connection) {
					lease.connection = t.Open(Get(s).origin);
					lease.opened = steady_clock::now();
				}
				StopAfter stop((i * 7 + w) % 5 == 0 ? i % 13 : 20000);
				auto a = Send(*lease.connection, Get(s), stop.canceller);
				const bool good = a.Answered() ? a.response.body.size() == 5000 : a.failure == Failure::CANCELLED;
				wrong += !good;
				if (a.reusable) {
					pool.Return("k", std::move(lease), steady_clock::now());
				}
			}
			return wrong;
		}));
	}
	for (auto &w : workers) {
		CHECK(w.get() == 0);
	}
}

TEST_CASE("Exchange, pool and transport together", "[http][transport][exchange]") {
	std::atomic<int> n {0};
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			const int i = n++;
			if (i == 1) {
				return; // closes an idle connection as soon as it is used
			}
			if (i == 3) {
				p.Answer(503, "Retry-After: 0\r\n");
				continue;
			}
			p.Answer(200, "", "ok");
		}
	});
	HttplibTransport t(Config());
	ConnectionPool pool;
	SharedGovernor governor;
	ExchangeParts parts {t, pool, governor, Clock::System()};
	for (int i = 0; i < 3; i++) {
		auto o = Exchange(parts, Get(s), Within(20000)).Run();
		INFO(o.attempt.error);
		CHECK(o.attempt.response.body == "ok");
	}
	CHECK(n == 5);
	CHECK(s.connections == 2);
}

TEST_CASE("an attempt says whether a connection was opened for it", "[http][transport]") {
	Site s(Tls(), [](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			p.Answer(200, "", "ok");
			if (asked.line.find("/last") != std::string::npos) {
				return; // and closes
			}
		}
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	CHECK(Send(*c, Get(s)).opened);
	CHECK_FALSE(Send(*c, Get(s, "/last")).opened);
	std::this_thread::sleep_for(milliseconds(100));
	CHECK(Send(*c, Get(s)).opened); // the old one was closed in between, which the transport notices itself
}

TEST_CASE("a connection that breaks during the TLS handshake counts as one that could not be made", "[http][transport]") {
	const bool reset = GENERATE(false, true);
	Site s(Options(), [&](Peer &p) {
		p.Read(); // the client's greeting
		if (reset) {
			p.Reset();
		}
	});
	auto a = Once(Config(), Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(s.port) + "/")));
	CHECK(a.failure == Failure::CONNECT); // which a policy may repeat
	CHECK(a.sent == Sent::NO);
	CHECK(a.error == "no secure connection to localhost: the connection broke during the TLS handshake");
}

TEST_CASE("a TLS handshake that failed is told apart from a certificate that was refused", "[http][transport]") {
	SECTION("not TLS at all") {
		Site s(Options(), [](Peer &p) {
			p.Read();
			p.Write("HTTP/1.1 400 Bad Request\r\n\r\n");
			std::this_thread::sleep_for(milliseconds(100));
		});
		auto a = Once(Config(), Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(s.port) + "/")));
		CHECK(a.failure == Failure::TLS);
		CHECK_FALSE(a.distrusted);
	}
	SECTION("an alert") {
		Site s(Options(), [](Peer &p) {
			p.Read();
			p.Write(std::string("\x15\x03\x03\x00\x02\x02\x50", 7)); // fatal, internal_error
			std::this_thread::sleep_for(milliseconds(100));
		});
		auto a = Once(Config(), Request::Make("GET", ParseUrl("https://localhost:" + std::to_string(s.port) + "/")));
		CHECK(a.failure == Failure::TLS);
		CHECK_FALSE(a.distrusted);
		CHECK(a.sent == Sent::NO);
	}
	SECTION("a certificate nobody trusts") {
		Site s(Tls(), [](Peer &p) { p.Stall(); });
		auto c = Config();
		c.ca_pem = site::Authority("someone else").Cert();
		auto a = Once(c, Get(s));
		CHECK(a.failure == Failure::TLS);
		CHECK(a.distrusted);
	}
}
