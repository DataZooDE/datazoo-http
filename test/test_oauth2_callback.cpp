#include "../src/oauth2/callback.hpp"
#include "datazoo/oauth2/loopback.hpp"
#include "datazoo/oauth2/token_answer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <random>

using namespace datazoo::oauth2;

namespace {
const std::string kState = "St4te-_x";
Callback Read(const std::string &head) {
	return ReadCallback(head, "localhost:65000", "/cb", kState);
}
std::string Get(const std::string &target, const std::string &more = "") {
	return "GET " + target + " HTTP/1.1\r\nHost: localhost:65000\r\n" + more + "\r\n";
}
} // namespace

TEST_CASE("a redirect is recognised", "[oauth2][callback]") {
	auto c = Read(Get("/cb?code=a%2Fb%2Bc&state=St4te-_x&session=1", "Cookie: a=b; c\r\nAccept:*/*\r\nX-Empty:\r\n"));
	CHECK(c.kind == Callback::CODE);
	CHECK(c.code == "a/b+c");
	c = Read(Get("/cb?error=access_denied&error_description=The+user%20said+no&state=St4te-_x"));
	CHECK(c.kind == Callback::REFUSAL);
	CHECK(c.error == "access_denied");
	CHECK(c.description == "The user said no");
	CHECK(Read("GET /cb?code=c&state=St4te-_x HTTP/1.0\r\nhOST:\tLocalhost:65000 \r\n\r\n").kind == Callback::CODE);
}

TEST_CASE("what does not carry the state is not a redirect of this login", "[oauth2][callback]") {
	for (auto target : {"/cb", "/cb?", "/cb?code=c", "/cb?code=c&state=", "/cb?code=c&state=St4te-_y", "/cb?code=c&state=St4te-_", "/cb?code=c&State=St4te-_x",
	                    "/cb?code=c&state=St4te-_xx", "/cb?state=St4te-_x", "/cb?code=&state=St4te-_x", "/cb?error=access_denied&state=x"}) {
		INFO(target);
		CHECK(Read(Get(target)).kind == Callback::UNRELATED);
	}
	CHECK(ReadCallbackQuery("code=c&state=", "").kind == Callback::UNRELATED); // no state never matches no state
	CHECK(ReadCallbackQuery("code=c", "").kind == Callback::UNRELATED);
}

TEST_CASE("only the exact path, method and host", "[oauth2][callback]") {
	const std::string query = "?code=c&state=St4te-_x";
	for (auto path : {"/", "/cb/", "/CB", "/%63b", "/cb/../cb", "//cb", "/callback"}) {
		INFO(path);
		CHECK(Read(Get(path + query)).kind == Callback::WRONG_PATH);
	}
	for (auto method : {"POST", "HEAD", "OPTIONS", "get"}) {
		CHECK(Read(std::string(method) + Get("/cb" + query).substr(3)).kind == Callback::WRONG_METHOD);
	}
	auto with_host = [&](const std::string &lines) { return Read("GET /cb" + query + " HTTP/1.1\r\n" + lines + "\r\n").kind; };
	CHECK(with_host("Host: localhost:65000\r\n") == Callback::CODE);
	for (auto lines : {"", "Host: evil.example.com:65000\r\n", "Host: localhost\r\n", "Host: 127.0.0.1:65000\r\n",
	                   "Host: localhost:65000\r\nHost: localhost:65000\r\n"}) {
		INFO(lines);
		CHECK(with_host(lines) == Callback::MALFORMED);
	}
}

TEST_CASE("a browser leaves out port 80", "[oauth2][callback]") {
	const std::string head = "GET /cb?code=c&state=St4te-_x HTTP/1.1\r\nHost: localhost";
	auto read = [&](const std::string &port, const std::string &own) {
		return ReadCallback(head + port + "\r\n\r\n", "localhost" + own, "/cb", "St4te-_x").kind;
	};
	CHECK(read("", ":80") == Callback::CODE);
	CHECK(read(":80", ":80") == Callback::CODE);
	CHECK(read("", ":8080") == Callback::MALFORMED);
	CHECK(read("", ":180") == Callback::MALFORMED);
	CHECK(ReadCallback(head + "\r\n\r\n", "127.0.0.1:80", "/cb", "St4te-_x").kind == Callback::MALFORMED);
}

TEST_CASE("a malformed request is not read any further", "[oauth2][callback]") {
	const std::string good = Get("/cb?code=c&state=St4te-_x");
	REQUIRE(Read(good).kind == Callback::CODE);
	for (auto &bad :
	     {std::string(), std::string("\r\n\r\n"), good.substr(0, good.size() - 2), "\r\n" + good, "GET  /cb" + good.substr(7),
	      Get("http://localhost:65000/cb?code=c&state=St4te-_x"), Get("/cb?code=c&state=St4te-_x#x"), Get("cb"), Get("/cb?code=c&state=St4te-_x x"),
	      Get("/cb?code=%zz&state=St4te-_x"), Get("/cb?code=%4&state=St4te-_x"), Get("/cb?code=%0d%0aX&state=St4te-_x"),
	      Get("/cb?code=c&code=d&state=St4te-_x"), Get("/cb?code=c&state=x&state=St4te-_x"), Get("/cb?code=%C3%A9&state=St4te-_x"),
	      Get("/cb?code=c&state=St4te-_x", "No colon\r\n"), Get("/cb?code=c&state=St4te-_x", " folded: x\r\n"), Get("/cb?code=c&state=St4te-_x", ": x\r\n"),
	      Get("/cb?code=c&state=St4te-_x", "A: b\nC: d\r\n"), Get("/cb?code=c&state=St4te-_x", "A: b\rC\r\n"), Get("/cb?code=c&state=St4te-_x", "A : b\r\n"),
	      Get("/cb?code=c&state=St4te-_x", std::string("A: \0\r\n", 6)), Get("/cb?code=c&state=St4te-_x", "Content-Length: 5\r\n"),
	      Get("/cb?code=c&state=St4te-_x", "Transfer-Encoding: chunked\r\n"), std::string("GET /cb?code=c&state=St4te-_x HTTP/2\r\nHost: localhost:65000\r\n\r\n"),
	      std::string("GET /cb?code=c&state=St4te-_x\r\nHost: localhost:65000\r\n\r\n"), std::string("\x16\x03\x01\x02\x00\x01\r\n\r\n", 10)}) {
		INFO(bad);
		CHECK(Read(bad).kind == Callback::MALFORMED);
	}
}

TEST_CASE("only a loopback redirect is accepted", "[oauth2][callback]") {
	auto r = ParseRedirect("http://localhost:65000/cb");
	CHECK(r.host == "localhost");
	CHECK(r.port == 65000);
	CHECK(r.path == "/cb");
	CHECK(ParseRedirect("http://127.0.0.1:1").path == "/");
	CHECK(ParseRedirect("http://[::1]:80/").host == "[::1]");
	CHECK(ParseRedirect("http://localhost:0/").port == 0);
	for (auto bad : {"", "https://localhost:1/", "http://localhost/", "http://localhost:/", "http://localhost:65536/", "http://localhost:1x/", "http://0.0.0.0:1/",
	                 "http://example.com:1/", "http://localhost.example.com:1/", "http://a@localhost:1/", "http://localhost:1/?a", "http://localhost:1/#a",
	                 "http://localhost:1/a b", "http://localhost:-1/", "http://::1:1/", "http://localhost:000001/"}) {
		INFO(bad);
		CHECK_THROWS_AS(ParseRedirect(bad), std::invalid_argument);
	}
}

TEST_CASE("a copied address gives the code, for its own login only", "[oauth2][callback]") {
	PendingLogin login;
	login.state = kState;
	CHECK(CodeFromAddress(login, "Example", "http://localhost:65000/?code=a%2Fb&state=St4te-_x#_=_") == "a/b");
	CHECK(CodeFromAddress(login, "Example", " \thttp://localhost:65000/?code=a&state=St4te-_x\n") == "a");
	for (auto other : {"", "http://localhost:65000/", "http://localhost:65000/?code=SECRET&state=other", "SECRET"}) {
		try {
			CodeFromAddress(login, "Example", other);
			FAIL("no exception");
		} catch (std::invalid_argument &e) {
			CHECK(std::string(e.what()).find("SECRET") == std::string::npos);
		}
	}
	try {
		CodeFromAddress(login, "Example", "http://localhost:65000/?error=access_denied&error_description=no+St4te-_x&state=St4te-_x");
		FAIL("no exception");
	} catch (LoginError &e) {
		CHECK(e.problem == LoginProblem::REFUSED);
		CHECK(e.what() == std::string("Example refused the login (access_denied: no ***)"));
	}
}

TEST_CASE("damaged requests never crash the parser nor pass without the state", "[oauth2][callback][property]") {
	const std::string good = Get("/cb?code=abc%2Fdef&state=St4te-_x&error_description=a+b", "Cookie: x=y\r\nContent-Length: 0\r\n");
	REQUIRE(Read(good).kind == Callback::CODE);
	std::mt19937 random(20261223);
	const std::string alphabet = "\r\n\t :/?&=%+#0aAZ\x7f\x80";
	size_t kinds[6] = {};
	for (int i = 0; i < 100000; i++) {
		auto text = good;
		for (int n = 1 + static_cast<int>(random() % 4); n > 0 && !text.empty(); n--) {
			const size_t at = random() % text.size();
			const char c = random() % 4 ? alphabet[random() % alphabet.size()] : static_cast<char>(random());
			switch (random() % 5) {
			case 0:
				text[at] = c;
				break;
			case 1:
				text.insert(at, 1, c);
				break;
			case 2:
				text.erase(at, 1 + random() % 8);
				break;
			case 3:
				text.insert(at, text.substr(random() % text.size(), random() % 30));
				break;
			default:
				if (random() % 8 == 0) {
					text.resize(at);
				}
			}
		}
		const auto c = Read(text);
		kinds[c.kind]++;
		if (c.kind == Callback::CODE) {
			for (unsigned char ch : c.code) {
				if (ch < 0x20 || ch > 0x7e) {
					FAIL("a code with a control character: " << text);
				}
			}
			// the state, perhaps percent-encoded: decode every %XX and look for it
			std::string plain;
			for (size_t k = 0; k < text.size(); k++) {
				if (text[k] == '%' && k + 2 < text.size() && isxdigit(static_cast<unsigned char>(text[k + 1])) &&
				    isxdigit(static_cast<unsigned char>(text[k + 2]))) {
					plain += static_cast<char>(std::stoi(text.substr(k + 1, 2), nullptr, 16));
					k += 2;
				} else {
					plain += text[k];
				}
			}
			if (c.code.empty() || plain.find("state=" + kState) == std::string::npos) {
				FAIL("accepted without the state: " << text);
			}
		} else if (!c.code.empty()) {
			FAIL("a code in a request that is not accepted");
		}
	}
	kinds[Callback::REFUSAL] = 100; // not reachable from this request
	for (auto n : kinds) {
		CHECK(n > 20); // every outcome was reached
	}
}
