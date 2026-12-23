#include "datazoo/oauth2/grants.hpp"
#include "datazoo/oauth2/token_login.hpp"
#include "http_script.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace datazoo::oauth2;
using namespace script;

namespace {
Attempt Tokens(const std::string &access) {
	return Answer(200, {}, "{\"access_token\":\"" + access + "\",\"expires_in\":3600}");
}
//! An API and the token endpoint of its login, each with its own governor.
struct Two {
	World api;
	World auth;
	TokenStore store {256, api.clock};
	Provider provider;
	Client client;
	Two(std::deque<Attempt> api_answers, std::deque<Attempt> auth_answers) : api(std::move(api_answers)), auth(std::move(auth_answers)) {
		provider.token_url = "https://auth.example.com/token";
		client.id = "app";
		client.secret = "client-secret";
	}
	ClientCredentialsGrant Grant() {
		return ClientCredentialsGrant({{auth.site, auth.pool, auth.governor, auth.clock}}, provider, client);
	}
};
const Origin kApi = ParseUrl("https://api.example.com").origin;
} // namespace

TEST_CASE("a request gets a token, and a new one after a 401", "[oauth2][login]") {
	Two t({Answer(200), Answer(401), Answer(200)}, {Tokens("t1"), Tokens("t2")});
	auto grant = t.Grant();
	TokenLogin login(kApi, "id", t.store, grant);
	t.api.login = &login;
	CHECK(t.api.Run().attempt.response.status == 200);
	CHECK(t.api.site.sent[0].Authorization() == "Bearer t1");
	CHECK(t.api.Run().attempt.response.status == 200);
	REQUIRE(t.api.site.sent.size() == 3);
	CHECK(t.api.site.sent[1].Authorization() == "Bearer t1");
	CHECK(t.api.site.sent[2].Authorization() == "Bearer t2");
	CHECK(t.auth.site.sent.size() == 2);
	CHECK(login.Identity() == "id");
}

TEST_CASE("a token stays on its origin", "[oauth2][login]") {
	Two t({Answer(200)}, {Tokens("t1")});
	auto grant = t.Grant();
	TokenLogin login(kApi, "id", t.store, grant);
	t.api.login = &login;
	for (auto url : {"https://files.example.com/", "http://api.example.com/", "https://api.example.com:8443/"}) {
		t.api.Run(Request::Make("GET", ParseUrl(url)));
		CHECK(t.api.site.sent.back().Authorization().empty());
	}
	CHECK(t.auth.site.sent.empty()); // not even fetched
}

TEST_CASE("a login that fails ends the request with its reason", "[oauth2][login]") {
	Two t({Answer(200)}, {Answer(401, {}, R"({"error":"invalid_client"})")});
	auto grant = t.Grant();
	TokenLogin login(kApi, "id", t.store, grant);
	t.api.login = &login;
	CHECK_THROWS_AS(t.api.Run(), LoginError);
	CHECK(t.api.site.sent.empty());
	CHECK(t.api.governor.governor.InFlight() == 0);
}
