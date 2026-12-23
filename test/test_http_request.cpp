#include "datazoo/http/redactor.hpp"
#include "datazoo/http/request.hpp"

#include <catch2/catch_test_macros.hpp>

#include <stdexcept>

using namespace datazoo::http;

TEST_CASE("a URL splits into origin and an untouched target", "[http][url]") {
	auto u = ParseUrl("HTTPS://Files.Example.com/a%2fb/c+d?z=1&a=%7e&z=1&sig=ab%2Bc%3D#part");
	CHECK(u.origin.scheme == "https");
	CHECK(u.origin.host == "files.example.com");
	CHECK(u.origin.port == 443);
	CHECK(u.target == "/a%2fb/c+d?z=1&a=%7e&z=1&sig=ab%2Bc%3D");
	CHECK(ParseUrl("https://h").target == "/");
	CHECK(ParseUrl("https://h?q=1").target == "/?q=1");
	CHECK(ParseUrl("http://[::1]:8080/x").origin.host == "[::1]");
	CHECK(ParseUrl("http://[::1]:8080/x").origin.port == 8080);
	CHECK(ParseUrl("https://h:443/").origin == ParseUrl("https://H/").origin);
	CHECK(ParseUrl("https://h:443/").origin.Base() == "https://h");
	CHECK(ParseUrl("https://h:8443/").origin.Base() == "https://h:8443");
	CHECK(ParseUrl("http://h/").origin != ParseUrl("https://h/").origin);
	CHECK(ParseUrl("https://h/").origin != ParseUrl("https://h:8443/").origin);
}

TEST_CASE("a URL that hides where it goes is refused, without repeating it", "[http][url]") {
	for (auto bad : {"", "h/x", "ftp://h/", "https://", "https:///x", "https://user:secret@h/", "https://good.example@evil.example/",
	                 "https://h:0/", "https://h:99999/", "https://h:x/", "https://h:/", "https://h\\@evil/", "https://h /",
	                 "https://[::1", "https://[::1]x/", "https://a:b:1/", "https://h\r\n/"}) {
		INFO(bad);
		try {
			ParseUrl(bad);
			FAIL("accepted");
		} catch (std::invalid_argument &e) {
			CHECK(std::string(e.what()).find("secret") == std::string::npos);
		}
	}
}

TEST_CASE("a request that would become two is refused", "[http][request]") {
	auto good = Request::Make("GET", ParseUrl("https://h/x?a=b"));
	CHECK(good.repeat == Repeat::SAFE);
	CHECK(Request::Make("HEAD", ParseUrl("https://h")).repeat == Repeat::SAFE);
	CHECK(Request::Make("DELETE", ParseUrl("https://h")).repeat == Repeat::NOT_PROCESSED_ONLY);
	CHECK_NOTHROW(ValidateRequest(good));

	for (auto target : {"/a b", "/a\r\nHost: evil", "/a\nb", "x", "", "/a\x7f"}) {
		auto r = good;
		r.target = target;
		INFO(target);
		CHECK_THROWS_AS(ValidateRequest(r), std::invalid_argument);
	}
	auto nul = good;
	nul.target = std::string("/a\0b", 4);
	CHECK_THROWS_AS(ValidateRequest(nul), std::invalid_argument);
	auto method = good;
	method.method = "GET /x";
	CHECK_THROWS_AS(ValidateRequest(method), std::invalid_argument);
	for (auto &h : HeaderList {{"X-A", "b\r\nX-B: c"}, {"X-A", std::string("b\0c", 3)}, {"X A", "b"}, {"", "b"}, {"X-A:", "b"},
	                           {"Host", "evil"}, {"content-length", "3"}, {"Transfer-Encoding", "chunked"},
	                           {"Authorization", "Bearer x"}, {"Proxy-Authorization", "x"}}) {
		auto r = good;
		r.headers = {h};
		INFO(h.first);
		CHECK_THROWS_AS(ValidateRequest(r), std::invalid_argument);
	}
	for (auto host : {"a b", "a\r\nX: y", "a/b", "u@a"}) {
		auto r = good;
		r.host = host;
		INFO(host);
		CHECK_THROWS_AS(ValidateRequest(r), std::invalid_argument);
	}
	auto elsewhere = good;
	elsewhere.host = "[::1]:81";
	CHECK_NOTHROW(ValidateRequest(elsewhere));
	auto text = good;
	text.headers = {{"X-Name", "K\xc3\xbchlung\tok"}};
	CHECK_NOTHROW(ValidateRequest(text));
	text.content_type = "application/json\r\nX: y";
	CHECK_THROWS_AS(ValidateRequest(text), std::invalid_argument);
}

TEST_CASE("headers are found in any case and joined", "[http][request]") {
	Response r;
	r.headers = {{"link", "<a>"}, {"etag", "1"}, {"link", "<b>"}};
	CHECK(r.Header("Link") == "<a>, <b>");
	CHECK(r.Header("ETag") == "1");
	CHECK(r.Header("none").empty());
}

TEST_CASE("a secret is removed in every form it can take", "[http][redactor]") {
	Redactor r;
	const std::string secret = "p\"s/+ w=rd";
	r.Add(secret);
	for (auto &form : {secret, PercentEncode(secret), JsonEscape(secret), Base64Encode(secret)}) {
		INFO(form);
		CHECK(r.Redact("a " + form + " b " + form) == "a *** b ***");
	}
	CHECK(r.Redact("a p\\\"s\\/+ w=rd") == "a ***"); // JSON may also escape the slash, and many serializers do
	CHECK(PercentEncode("a b~/") == "a%20b~%2F");
	CHECK(Base64Encode("user:pass") == "dXNlcjpwYXNz");
	CHECK(Base64Encode("ab") == "YWI=");
	CHECK(Base64Encode("").empty());
}

TEST_CASE("a secret inside a longer one leaves no rest, short ones are ignored", "[http][redactor]") {
	Redactor r;
	r.Add("token");
	r.Add("token-long");
	r.Add("abc");
	CHECK(r.Redact("token-long token abc") == "*** *** abc");
}

TEST_CASE("the redactor is bounded and drops the oldest", "[http][redactor]") {
	Redactor r(2);
	r.Add("first-secret");
	r.Add("second-secret");
	r.Add("first-secret"); // used again: young
	r.Add("third-secret");
	CHECK(r.Redact("first-secret second-secret third-secret") == "*** second-secret ***");
}
