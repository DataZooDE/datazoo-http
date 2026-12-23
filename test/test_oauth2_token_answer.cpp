#include "../src/oauth2/json.hpp"
#include "datazoo/http/redactor.hpp"
#include "datazoo/oauth2/token_answer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <random>

using namespace datazoo::oauth2;

namespace {
bool Json(const std::string &text) {
	JsonFields fields;
	return ReadJsonObject(text, fields);
}
bool Parses(const std::string &body) {
	TokenAnswer a;
	std::string why;
	const bool ok = ParseTokenAnswer(body, a, why);
	CHECK(ok == why.empty());
	return ok;
}
} // namespace

TEST_CASE("a token answer is read", "[oauth2][answer]") {
	TokenAnswer a;
	std::string why;
	REQUIRE(ParseTokenAnswer(R"( {"access_token":"at-1","token_type":"Bearer","expires_in":3600,"refresh_token":"rt\/1",
	    "scope":"read write","extra":{"a":[1,{"b":null}],"c":true}} )",
	                         a, why));
	CHECK(a.access_token == "at-1");
	CHECK(a.refresh_token == "rt/1");
	CHECK(a.scope == "read write");
	CHECK(a.expires_in == 3600);
}

TEST_CASE("the lifetime may be a string, a fraction, missing or nonsense", "[oauth2][answer]") {
	auto lifetime = [](const std::string &value) {
		TokenAnswer a;
		std::string why;
		REQUIRE(ParseTokenAnswer("{\"access_token\":\"t\",\"expires_in\":" + value + "}", a, why));
		return a.expires_in;
	};
	CHECK(lifetime("\"1799\"") == 1799);
	CHECK(lifetime("59.9") == 59);
	CHECK(lifetime("1e3") == 1000);
	for (auto unknown : {"0", "-5", "null", "\"\"", "\"soon\"", "\"12x\"", "\"-1\"", "[]", "{}"}) {
		INFO(unknown);
		CHECK(lifetime(unknown) == 0);
	}
	CHECK(lifetime("1e300") == int64_t(10) * 365 * 86400); // no overflow
	CHECK(lifetime("\"99999999999999999999999\"") == int64_t(10) * 365 * 86400);
}

TEST_CASE("what is not a token answer is refused without repeating it", "[oauth2][answer]") {
	for (auto body : {"", "<html>secret-token</html>", "[]", "\"secret-token\"", "{}", R"({"access_token":""})", R"({"access_token":7})",
	                  R"({"access_token":"secret-token")", R"({"access_token":"secret-token"} x)",
	                  R"({"access_token":"secret-token","access_token":"other"})", R"({"access_token":"secret-token\r\nX-Evil: 1"})",
	                  R"({"access_token":"secret token"})", R"({"access_token":"secret-token\u00e9"})",
	                  R"({"access_token":"secret-token","token_type":"mac"})", R"({"access_token":"secret-token","refresh_token":"a\nb"})"}) {
		INFO(body);
		TokenAnswer a;
		std::string why;
		CHECK_FALSE(ParseTokenAnswer(body, a, why));
		CHECK_FALSE(why.empty());
		CHECK(why.find("secret") == std::string::npos);
		CHECK(a.access_token.empty());
	}
}

TEST_CASE("JSON is read strictly", "[oauth2][json]") {
	for (auto good : {"{}", " { } ", R"({"a":"\ud83d\ude00\u0041\\\"\b\f\n\r\t"})", R"({"a":-0.5e-3,"b":[],"c":[[],{}],"d":false})"}) {
		INFO(good);
		CHECK(Json(good));
	}
	for (auto bad : {"{", "}", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "{,}", "{a:1}", "{'a':1}", "{\"a\":01}", "{\"a\":+1}", "{\"a\":.5}",
	                 "{\"a\":1.}", "{\"a\":1e}", "{\"a\":NaN}", "{\"a\":tru}", "{\"a\":\"\\x\"}", "{\"a\":\"\\u12g4\"}", "{\"a\":\"\\ud83d\"}",
	                 "{\"a\":\"\\ude00\"}", "{\"a\":\"\n\"}", "{\"a\":\"", "{\"a\":[1,]}", "{\"a\":[1 2]}", "{\"a\":1}{}", "{\"a\":1,\"a\":2}"}) {
		INFO(bad);
		CHECK_FALSE(Json(bad));
	}
	CHECK_FALSE(Json("{\"a\":" + std::string(100000, '[')));                                         // no stack overflow
	CHECK_FALSE(Json("{\"a\":" + std::string(100000, '[') + std::string(100000, ']') + "}"));
	JsonFields f;
	REQUIRE(ReadJsonObject(R"({"a":"\ud83d\ude00\u00e9","n":[7,8]})", f));
	CHECK(f["a"].text == "\xF0\x9F\x98\x80\xC3\xA9");
	CHECK(f["n"].number == 7);
}

TEST_CASE("only registered error codes are repeated", "[oauth2][answer]") {
	auto e = ParseErrorAnswer(R"({"error":"invalid_grant","error_description":"The token\r\nhas expired","error_codes":[70008,1]})", {});
	CHECK(e.Text() == "invalid_grant: The token has expired");
	CHECK(e.number == 70008);
	CHECK(ParseErrorAnswer(R"({"error":"invalid_client"})", {}).Text() == "invalid_client");
	for (auto body : {R"({"error":"tok-abcdefgh","error_description":"x"})", R"({"error":{"message":"x"}})", "<html>", ""}) {
		INFO(body);
		CHECK_FALSE(ParseErrorAnswer(body, {}).Known());
		CHECK(ParseErrorAnswer(body, {}).Text().empty());
	}
}

TEST_CASE("a description never contains a secret, whole, encoded or in part", "[oauth2][answer]") {
	const std::string secret = "s3cr\"t/VALUE+with=signs";
	const std::vector<std::string> secrets = {secret, "abc"};
	for (auto &echo : {secret, datazoo::http::PercentEncode(secret), datazoo::http::JsonEscape(secret), datazoo::http::Base64Encode(secret),
	                   secret.substr(0, 12), secret.substr(9), std::string("abc"), std::string("s3cr%22t%2fvalue%2bwith%3dsigns")}) {
		INFO(echo);
		const auto text = CleanText("bad value " + echo + " given", secrets);
		CHECK(text.find(echo) == std::string::npos);
		for (size_t i = 0; i + 8 <= secret.size(); i++) {
			CHECK(text.find(secret.substr(i, 8)) == std::string::npos);
		}
		CHECK(text.find("bad value ***") == 0);
		CHECK(text.substr(text.size() - 6) == " given");
	}
	// shortened after it was cleaned, not in the middle of a character
	const auto cut = CleanText(std::string(199, 'x') + "\xC3\xA9" + std::string(50, 'y'), {});
	CHECK(cut == std::string(199, 'x') + "...");
	CHECK(CleanText(std::string(195, 'x') + secret, {secret}).find("s3cr") == std::string::npos);
	CHECK(CleanText("a\x01\x7f\tb", {}) == "a b");
}

TEST_CASE("damaged token answers never crash the parser and never leak", "[oauth2][answer][property]") {
	const std::string good = R"({"access_token":"at-SECRETSECRET","token_type":"bearer","expires_in":"3600","refresh_token":"rt-\u0041",)"
	                         R"("scope":"a b","x":[1,2.5e1,{"y":[true,false,null]}],"error":"invalid_grant","error_description":"no"})";
	REQUIRE(Parses(good));
	std::mt19937 random(20261223);
	const std::string alphabet = "{}[]\",:\\u0dD8\n eE+-.9tfn\x80\xff";
	size_t parsed = 0;
	for (int i = 0; i < 60000; i++) {
		auto text = good;
		for (int n = 1 + static_cast<int>(random() % 4); n > 0 && !text.empty(); n--) {
			const size_t at = random() % text.size();
			const char c = random() % 4 ? alphabet[random() % alphabet.size()] : static_cast<char>(random());
			switch (random() % 4) {
			case 0:
				text[at] = c;
				break;
			case 1:
				text.insert(at, 1, c);
				break;
			case 2:
				text.erase(at, 1 + random() % 8);
				break;
			default:
				text.resize(at);
			}
		}
		TokenAnswer a;
		std::string why;
		if (ParseTokenAnswer(text, a, why)) {
			parsed++;
			for (unsigned char ch : a.access_token) {
				if (ch <= 0x20 || ch >= 0x7f) {
					FAIL("a token that cannot be a header value: " << text);
				}
			}
		} else if (why.empty() || why.find("SECRET") != std::string::npos) {
			FAIL(why);
		}
		ParseErrorAnswer(text, {"at-SECRETSECRET"});
	}
	CHECK(parsed > 100);
}
