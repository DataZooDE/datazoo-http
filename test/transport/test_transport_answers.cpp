#include "common.hpp"

TEST_CASE("a request goes out as it is and the answer comes back", "[http][transport]") {
	Asked asked;
	auto serve = [&](Peer &p) {
		while (p.Next(asked)) {
			p.Answer(200, "X-One: 1\r\nSet-Cookie: a=b\r\nX-One: 2\r\n", "hello");
		}
	};
	const bool tls = GENERATE_COPY(false, true);
	Site s(tls ? Tls() : Options(), serve);
	auto r = Request::Make("POST", ParseUrl(s.Url("/a%2Fb/c?z=1&a=%7e+x%20&sig=a%2Bb==;c|{}&&empty=&u=%C3%A4")));
	r.headers = {{"X-Custom", "v"}, {"User-Agent", "mine"}};
	r.body = "{}";
	r.content_type = "application/json";
	HttplibTransport t(Config());
	auto a = t.Open(r.origin)->Send(r, {{"Authorization", "Bearer x"}}, Within(10000));
	INFO(a.error);
	REQUIRE(a.Answered());
	CHECK(asked.line == "POST /a%2Fb/c?z=1&a=%7e+x%20&sig=a%2Bb==;c|{}&&empty=&u=%C3%A4 HTTP/1.1");
	CHECK(asked.Has("Host: localhost:" + std::to_string(s.port)));
	CHECK(asked.Has("X-Custom: v"));
	CHECK(asked.Has("User-Agent: mine"));
	CHECK(asked.Has("Authorization: Bearer x"));
	CHECK(asked.Has("Content-Type: application/json"));
	CHECK(asked.Has("Content-Length: 2"));
	CHECK(!asked.Mentions("Expect"));
	CHECK(asked.body == "{}");
	CHECK(a.response.status == 200);
	CHECK(a.response.body == "hello");
	CHECK(a.response.Header("X-One") == "1, 2");
	CHECK(a.response.headers.front().first == "x-one");
	CHECK(a.sent == Sent::YES);
	CHECK(a.reusable);
	CHECK(a.error.empty());
	CHECK(!a.sink_touched);
}

TEST_CASE("the names of the headers are also kept as the site spelled them", "[http][transport]") {
	Site s(Options(), [](Peer &p) {
		Asked asked;
		const auto zipped = Gzip("hello");
		while (p.Next(asked)) {
			const bool gzip = Contains(asked.line, "/gzip");
			p.Answer(200, std::string("X-One: 1\r\nset-cookie: a=b\r\nSet-Cookie: c=d\r\nETag: e\r\n") + (gzip ? "Content-Encoding: gzip\r\n" : ""),
			         gzip ? zipped : "hello");
		}
	});
	for (auto target : {"/", "/gzip"}) {
		const auto r = Once(Config(), Get(s, target)).response;
		CHECK(r.body == "hello");
		REQUIRE(r.names.size() == r.headers.size());
		CHECK(std::vector<std::string>(r.names.begin(), r.names.begin() + 4) ==
		      std::vector<std::string> {"X-One", "set-cookie", "Set-Cookie", "ETag"});
		CHECK(r.headers[2] == std::make_pair(std::string("set-cookie"), std::string("c=d")));
	}
}

TEST_CASE("another name in the Host header changes nothing else", "[http][transport]") {
	Asked asked;
	const bool tls = GENERATE(false, true);
	Site s(tls ? Tls() : Options(), [&](Peer &p) {
		p.Next(asked);
		p.Answer(200, "", "hello");
	});
	auto r = Get(s);
	r.host = "other.example:81";
	const auto a = Once(Config(), r);
	INFO(a.error);
	CHECK(a.response.body == "hello"); // it still connects to localhost and checks its certificate
	CHECK(asked.Has("Host: other.example:81"));
	CHECK(!asked.Mentions("localhost"));
}

TEST_CASE("every method and status is only passed on", "[http][transport]") {
	std::vector<Asked> all(1);
	Site s(Options(), [&](Peer &p) {
		while (p.Next(all.back())) {
			const auto line = all.back().line;
			all.emplace_back();
			if (Contains(line, "/redirect")) {
				p.Answer(302, "Location: /elsewhere\r\n", "moved");
			} else if (Contains(line, "/none")) {
				p.Write("HTTP/1.1 204 No\r\n\r\n");
			} else if (Contains(line, "HEAD")) {
				p.Write("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nContent-Encoding: gzip\r\n\r\n");
			} else if (Contains(line, "/continue")) {
				p.Write("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Made\r\nContent-Length: 1\r\n\r\nx");
			} else {
				p.Answer(Contains(line, "/401") ? 401 : 500, "", "no");
			}
		}
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	auto go = [&](const char *method, const char *target) { return Send(*c, Request::Make(method, ParseUrl(s.Url(target)))); };
	auto a = go("GET", "/redirect");
	CHECK(a.response.status == 302);
	CHECK(a.response.Header("location") == "/elsewhere");
	CHECK(a.response.body == "moved");
	a = go("DELETE", "/none");
	CHECK(a.response.status == 204);
	a = go("HEAD", "/x");
	CHECK(a.response.status == 200);
	CHECK(a.response.Header("content-length") == "1000");
	CHECK(a.response.Header("content-encoding") == "gzip");
	a = go("PATCH", "/continue");
	CHECK(a.response.status == 201);
	CHECK(a.response.body == "x");
	CHECK(go("GET", "/401").response.status == 401);
	CHECK(go("PROPFIND", "/500").response.status == 500);
	CHECK(s.connections == 1);
	CHECK(s.requests == 6);
}

TEST_CASE("an empty body has one Content-Length", "[http][transport]") {
	std::vector<Asked> all(1);
	Site s(Options(), [&](Peer &p) {
		while (p.Next(all.back())) {
			all.emplace_back();
			p.Answer(200);
		}
	});
	const bool source = GENERATE(false, true);
	HttplibTransport t(Config());
	for (std::string method : {"PUT", "POST", "PATCH", "DELETE", "MERGE"}) {
		auto r = Request::Make(method, ParseUrl(s.Url()));
		if (source) {
			r.body_source_bytes = 0;
			r.body_source = [](uint64_t, char *, size_t) -> size_t { return 0; };
		}
		REQUIRE(Send(*t.Open(r.origin), r).Answered());
		const auto &headers = all[all.size() - 2].headers;
		size_t count = 0;
		for (auto at = headers.find("Content-Length:"); at != std::string::npos; at = headers.find("Content-Length:", at + 1)) {
			count++;
		}
		INFO(method << (source ? " with a source" : "") << headers);
		CHECK(count == (source || method[0] == 'P' ? 1 : 0)); // what has no body needs none
	}
}

TEST_CASE("cookies are ignored", "[http][transport]") {
	Asked second;
	Site s(Options(), [&](Peer &p) {
		Asked first;
		p.Next(first);
		p.Answer(200, "Set-Cookie: session=1\r\n");
		p.Next(second);
		p.Answer(200);
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	Send(*c, Get(s));
	REQUIRE(Send(*c, Get(s)).Answered());
	CHECK(!second.Mentions("ookie"));
}

TEST_CASE("only a connection that is in order is reusable", "[http][transport]") {
	std::string answer;
	bool expected = false;
	SECTION("close") {
		answer = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
	}
	SECTION("Close") {
		answer = "HTTP/1.1 200 OK\r\nConnection: Close\r\nContent-Length: 2\r\n\r\nok";
	}
	SECTION("HTTP/1.0") {
		answer = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
	}
	SECTION("chunked") {
		answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
		expected = true;
	}
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write(answer);
			p.Stall();
		}
	});
	auto a = Once(Config(), Get(s));
	INFO(a.error);
	CHECK(a.response.body == "ok");
	CHECK(a.reusable == expected);
}

#ifdef __linux__ // elsewhere a program has no say in when the system acknowledges
TEST_CASE("a site that sends an answer in small pieces is not kept waiting", "[http][transport]") {
	auto options = GENERATE(false, true) ? Tls() : Options();
	options.nodelay = false;
	std::vector<std::string> pieces;
	SECTION("head and body") {
		pieces = {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", "ok"};
	}
	SECTION("chunks") {
		pieces = {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "1\r\no\r\n", "1\r\nk\r\n", "0\r\n\r\n"};
	}
	Site s(options, [&](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			for (auto &piece : pieces) {
				p.Write(piece);
			}
		}
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	Send(*c, Get(s));
	const auto start = steady_clock::now();
	for (int i = 0; i < 20; i++) {
		REQUIRE(Send(*c, Get(s)).response.body == "ok");
	}
	CHECK(Since(start) < 400); // a delayed acknowledgement takes 40 ms
	CHECK(s.connections == 1);
}
#endif

TEST_CASE("bytes nobody asked for do not become the next answer", "[http][transport]") {
	const bool together = GENERATE(false, true);
	Site s(GENERATE(false, true) ? Tls() : Options(), [&](Peer &p) {
		Asked asked;
		p.Next(asked);
		const std::string smuggled = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nsmuggled";
		const std::string first = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
		p.Write(together ? first + smuggled : first);
		p.Write(together ? "" : smuggled);
		if (p.Next(asked)) {
			p.Answer(200, "", "second on the old connection");
		}
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	CHECK(Send(*c, Get(s)).response.body == "first");
	std::this_thread::sleep_for(milliseconds(100));
	CHECK(Send(*c, Get(s)).response.body != "smuggled");
}

TEST_CASE("an answer that ends with the connection", "[http][transport]") {
	SECTION("plain") {
		Site s(Options(), [&](Peer &p) {
			Asked asked;
			p.Next(asked);
			p.Write("HTTP/1.1 200 OK\r\n\r\nall of it");
		});
		auto a = Once(Config(), Get(s));
		CHECK(a.response.body == "all of it");
		CHECK(!a.reusable);
	}
	SECTION("TLS without its proper end may have been cut off by anybody") {
		Site s(Tls(), [&](Peer &p) {
			Asked asked;
			p.Next(asked);
			p.Write("HTTP/1.1 200 OK\r\n\r\nhalf of");
			SSL_set_quiet_shutdown(p.ssl, 1);
		});
		auto a = Once(Config(), Get(s));
		CHECK(a.failure == Failure::RECEIVE);
		CHECK(a.sent == Sent::YES);
	}
}

TEST_CASE("an incomplete answer is a failure", "[http][transport]") {
	std::string answer;
	SECTION("length") {
		answer = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf";
	}
	SECTION("chunk") {
		answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nha";
	}
	SECTION("last chunk") {
		answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n";
	}
	SECTION("gzip") {
		const auto z = Gzip(std::string(10000, 'x') + "end").substr(0, 30);
		answer = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + std::to_string(z.size()) + "\r\n\r\n" + z;
	}
	SECTION("not gzip") {
		answer = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nhalf";
	}
	SECTION("a compression nobody asked for") {
		answer = "HTTP/1.1 200 OK\r\nContent-Encoding: snappy\r\nContent-Length: 4\r\n\r\nhalf";
	}
	auto sent = Sent::YES;
	SECTION("only an answer in between") {
		sent = Sent::MAYBE;
		answer = "HTTP/1.1 103 Early Hints\r\n\r\n";
	}
	SECTION("after an answer in between") {
		answer = "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf";
	}
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write(answer);
		}
	});
	auto a = Once(Config(), Get(s));
	CHECK(a.failure == Failure::RECEIVE);
	CHECK(a.sent == sent);
	CHECK(!a.reusable);
	CHECK(!a.error.empty());
}

TEST_CASE("answers in between are skipped", "[http][transport]") {
	const std::string hints = "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
	const std::string text = std::string(20000, 'x') + "end";
	std::string answer, expected = text;
	bool closes = false;
	SECTION("before a length") {
		answer = hints + hints + "HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: " + std::to_string(text.size()) + "\r\n\r\n" + text;
	}
	SECTION("before chunks") {
		answer = hints + "HTTP/1.1 200 OK\r\nX-A: 1\r\nTransfer-Encoding: chunked\r\n\r\n4e23\r\n" + text + "\r\n0\r\n\r\n";
	}
	SECTION("before gzip") {
		const auto z = Gzip(text);
		answer = "HTTP/1.1 100 Continue\r\n\r\n" + hints + "HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Encoding: gzip\r\nContent-Length: " +
		         std::to_string(z.size()) + "\r\n\r\n" + z;
	}
	SECTION("before an answer that ends with the connection") {
		answer = hints + "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n" + text;
		closes = true;
	}
	SECTION("before nothing") {
		answer = hints + "HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\n";
		expected = "";
	}
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			for (size_t at = 0; at < answer.size(); at += 7001) { // in pieces
				p.Write(answer.substr(at, 7001));
				std::this_thread::sleep_for(milliseconds(5));
			}
			if (closes) {
				return;
			}
		}
	});
	auto a = Once(Config(), Get(s));
	INFO(a.error);
	CHECK(a.Answered());
	CHECK(a.response.status == (expected.empty() ? 204 : 200));
	CHECK(a.response.Header("x-a") == "1");
	CHECK(a.response.Header("link").empty());
	CHECK(a.response.body == expected);
	CHECK(a.took < milliseconds(1500));
}

TEST_CASE("gzip is undone, and not asked for with a range", "[http][transport]") {
	const std::string text(100000, 'x');
	Asked asked;
	Site s(Options(), [&](Peer &p) {
		while (p.Next(asked)) {
			p.Answer(200, "Content-Encoding: gzip\r\nContent-Type: text/plain\r\n", Gzip(text));
		}
	});
	auto r = Get(s);
	auto a = Once(Config(), r);
	CHECK(asked.Has("Accept-Encoding: gzip"));
	CHECK(a.response.body == text);
	CHECK(a.response.Header("content-encoding").empty()); // it is not any more
	CHECK(a.response.Header("content-length").empty());
	CHECK(a.response.Header("content-type") == "text/plain");

	r.headers = {{"Range", "bytes=0-9"}};
	a = Once(Config(), r);
	CHECK(asked.Has("Accept-Encoding: identity"));
	CHECK(a.response.body == Gzip(text)); // part of a compressed file, handed over as it came
	CHECK(a.response.Header("content-encoding") == "gzip");
}

TEST_CASE("gzip in several parts", "[http][transport]") {
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write("HTTP/1.1 200 OK\r\nContent-Encoding: GZIP\r\nTransfer-Encoding: chunked\r\n\r\n");
			for (char c : Gzip("one ") + Gzip("two")) {
				p.Write(Chunk(std::string(1, c)));
			}
			p.Write("0\r\n\r\n");
			p.Next(asked);
		}
	});
	auto a = Once(Config(), Get(s));
	INFO(a.error);
	CHECK(a.response.body == "one two");
	CHECK(a.reusable);
}

TEST_CASE("no more than max_body_bytes", "[http][transport]") {
	const bool sink = GENERATE(false, true);
	std::string answer;
	size_t most = 1000;
	SECTION("announced") {
		answer = "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\nx";
		most = 0;
	}
	SECTION("chunked") {
		answer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
		for (int i = 0; i < 100; i++) {
			answer += Chunk(std::string(500, 'x'));
		}
	}
	SECTION("until the end") {
		answer = "HTTP/1.1 200 OK\r\n\r\n" + std::string(100000, 'x');
	}
	SECTION("after decompression") {
		const auto z = Gzip(std::string(50000000, 'x'));
		answer = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + std::to_string(z.size()) + "\r\n\r\n" + z;
	}
	SECTION("in an error page") {
		answer = "HTTP/1.1 500 No\r\n\r\n" + std::string(100000, 'x');
	}
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write(answer);
			p.Stall();
		}
	});
	auto r = Get(s);
	r.max_body_bytes = 1000;
	size_t seen = 0;
	if (sink) {
		r.sink = [&](const char *, size_t n) {
			seen += n;
			return true;
		};
	}
	auto a = Once(Config(), r);
	CHECK(a.failure == Failure::TOO_LARGE);
	CHECK(a.sent == Sent::YES);
	CHECK(a.response.status != 0);
	CHECK(a.error == "the answer is larger than 1000 bytes");
	CHECK(seen <= most);
	CHECK(a.response.body.size() <= 1000);
}

TEST_CASE("a body of exactly max_body_bytes is fine", "[http][transport]") {
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		p.Next(asked);
		p.Answer(200, "", std::string(1000, 'x'));
		p.Next(asked);
		p.Answer(200);
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	auto r = Get(s);
	r.max_body_bytes = 1000;
	CHECK(Send(*c, r).response.body.size() == 1000);
	r.max_body_bytes = 0;
	CHECK(Send(*c, r).Answered());
}

TEST_CASE("a body takes no more memory than its announced size", "[http][transport][memory]") {
	const std::string file(5500000, 'x'); // growing by doubling ends well above this
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		p.Next(asked);
		p.Answer(200, "", file);
		p.Next(asked);
		p.Write("HTTP/1.1 200 OK\r\nContent-Length: 50000000\r\n\r\n"); // to HEAD
	});
	HttplibTransport t(Config());
	auto c = t.Open(Get(s).origin);
	auto a = Send(*c, Get(s));
	CHECK(a.response.body == file);
	CHECK(a.response.body.capacity() < file.size() + 100000);
	auto head = Get(s);
	head.method = "HEAD";
	const auto none = Send(*c, head);
	CHECK(none.Answered());
	CHECK(none.response.body.capacity() < 1000);
}

TEST_CASE("a sink takes the body of a success, not of an error", "[http][transport]") {
	std::string big;
	for (int i = 0; i < 300000; i++) {
		big += std::to_string(i);
	}
	int status = 200;
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Answer(status, "", big);
		}
	});
	std::string got;
	auto r = Get(s);
	r.sink = [&](const char *data, size_t n) {
		got.append(data, n);
		return true;
	};
	auto a = Once(Config(), r);
	CHECK(a.Answered());
	CHECK(got == big);
	CHECK(a.sink_touched);
	CHECK(a.response.body.empty());

	got.clear();
	status = 404;
	a = Once(Config(), r);
	CHECK(got.empty());
	CHECK(!a.sink_touched);
	CHECK(a.response.body == big);
}

TEST_CASE("a sink learns first what is coming", "[http][transport]") {
	std::string answer;
	Site s(Tls(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Write(answer);
		}
	});
	std::vector<std::string> seen;
	auto r = Get(s);
	r.on_head = [&](const Response &head) {
		seen.push_back(std::to_string(head.status) + " " + head.Header("content-range"));
		return true;
	};
	r.sink = [&](const char *data, size_t n) {
		seen.push_back(std::string(data, n));
		return true;
	};
	SECTION("a range") {
		answer = "HTTP/1.1 206 Text\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n\r\ndef";
		auto a = Once(Config(), r);
		CHECK(a.Answered());
		CHECK(a.response.status == 206);
		CHECK(seen == std::vector<std::string> {"206 bytes 3-5/6", "def"});
	}
	SECTION("an empty body") {
		answer = "HTTP/1.1 200 Text\r\nContent-Length: 0\r\n\r\n";
		auto a = Once(Config(), r);
		CHECK(a.Answered());
		CHECK(seen == std::vector<std::string> {"200 "});
		CHECK(!a.sink_touched);
	}
	SECTION("no body at all") {
		answer = "HTTP/1.1 204 Text\r\n\r\n";
		CHECK(Once(Config(), r).Answered());
		CHECK(seen == std::vector<std::string> {"204 "});
	}
	SECTION("an answer in between is not one") {
		answer = "HTTP/1.1 103 Text\r\nLink: </x>\r\n\r\nHTTP/1.1 200 Text\r\nContent-Length: 2\r\n\r\nab";
		CHECK(Once(Config(), r).Answered());
		CHECK(seen == std::vector<std::string> {"200 ", "ab"});
	}
	SECTION("an error is not for the sink") {
		answer = "HTTP/1.1 416 Text\r\nContent-Length: 2\r\n\r\nno";
		auto a = Once(Config(), r);
		CHECK(a.response.body == "no");
		CHECK(seen.empty());
	}
	SECTION("larger than allowed") {
		answer = "HTTP/1.1 200 Text\r\nContent-Length: 3\r\n\r\nabc";
		r.max_body_bytes = 2;
		CHECK(Once(Config(), r).failure == Failure::TOO_LARGE);
		CHECK(seen.empty());
	}
	SECTION("not what the caller wants") {
		answer = "HTTP/1.1 206 Text\r\nContent-Range: bytes 0-2/6\r\nContent-Length: 3\r\n\r\nabc";
		r.on_head = [](const Response &) { return false; };
		auto a = Once(Config(), r);
		CHECK(a.failure == Failure::SINK);
		CHECK(a.response.status == 206);
		CHECK(a.sent == Sent::YES);
		CHECK(!a.sink_touched);
		CHECK(!a.reusable);
		CHECK(seen.empty());
	}
	SECTION("the caller throws") {
		answer = "HTTP/1.1 200 Text\r\nContent-Length: 3\r\n\r\nabc";
		r.on_head = [](const Response &) -> bool { throw std::runtime_error("disk full"); };
		CHECK_THROWS_WITH(Once(Config(), r), "disk full");
		CHECK(seen.empty());
	}
}

TEST_CASE("a sink may give up or throw", "[http][transport]") {
	Site s(Options(), [&](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Answer(200, "", std::string(10000000, 'x'));
		}
	});
	auto r = Get(s);
	int calls = 0;
	r.sink = [&](const char *, size_t) {
		calls++;
		return false;
	};
	auto a = Once(Config(), r);
	CHECK(a.failure == Failure::SINK);
	CHECK(a.sent == Sent::YES);
	CHECK(a.sink_touched);
	CHECK(!a.reusable);
	CHECK(calls == 1);

	r.sink = [&](const char *, size_t) -> bool { throw std::runtime_error("disk full"); };
	CHECK_THROWS_WITH(Once(Config(), r), "disk full");
}

TEST_CASE("a body comes from a source", "[http][transport]") {
	std::string big;
	for (int i = 0; i < 300000; i++) {
		big += std::to_string(i);
	}
	Asked asked;
	Site s(Tls(), [&](Peer &p) {
		if (p.Next(asked)) {
			p.Answer(200);
		}
	});
	auto r = Request::Make("PUT", ParseUrl(s.Url()));
	r.body_source_bytes = big.size();
	r.body_source = [&](uint64_t offset, char *data, size_t size) {
		const auto n = std::min<size_t>(size, std::min<size_t>(big.size() - static_cast<size_t>(offset), 7777));
		memcpy(data, big.data() + offset, n);
		return n;
	};
	auto a = Once(Config(), r);
	INFO(a.error);
	CHECK(a.Answered());
	CHECK(asked.Has("Content-Length: " + std::to_string(big.size())));
	CHECK(asked.body == big);

	SECTION("that ends too early") {
		r.body_source = [&](uint64_t offset, char *data, size_t size) -> size_t {
			memset(data, 'x', size);
			return offset ? 0 : size;
		};
		a = Once(Config(), r);
		CHECK(a.failure == Failure::SINK);
		CHECK(a.sent == Sent::MAYBE);
	}
	SECTION("that says it wrote more than there was room for") {
		r.body_source = [&](uint64_t, char *, size_t size) { return size + 1; };
		CHECK(Once(Config(), r).failure == Failure::SINK);
	}
	SECTION("that throws") {
		r.body_source = [&](uint64_t, char *, size_t) -> size_t { throw std::runtime_error("file gone"); };
		CHECK_THROWS_WITH(Once(Config(), r), "file gone");
	}
	SECTION("that is empty") {
		r.body_source_bytes = 0;
		CHECK(Once(Config(), r).Answered());
		CHECK(asked.Has("Content-Length: 0"));
	}
}
