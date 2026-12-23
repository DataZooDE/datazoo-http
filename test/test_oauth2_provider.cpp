#include "datazoo/oauth2/oauth2_types.hpp"
#include "datazoo/oauth2/provider.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <set>

using namespace datazoo::oauth2;
using datazoo::http::Repeat;

namespace {
Provider Site() {
	Provider p;
	p.name = "Example";
	p.authorization_url = "https://auth.example.com/authorize";
	p.token_url = "https://auth.example.com/oauth/token";
	return p;
}
Client Confidential() {
	Client c;
	c.id = "my app";
	c.secret = "p+ss/w:rd";
	c.scope = "read write";
	return c;
}
const Params kRefresh = {{"grant_type", "refresh_token"}, {"refresh_token", "r&t=1"}};
} // namespace

TEST_CASE("a token request as a form, with the client in the body", "[oauth2][provider]") {
	auto r = MakeTokenRequest(Site(), Confidential(), kRefresh);
	CHECK(r.request.method == "POST");
	CHECK(r.request.origin.Base() == "https://auth.example.com");
	CHECK(r.request.target == "/oauth/token");
	CHECK(r.request.content_type == "application/x-www-form-urlencoded");
	CHECK(r.request.body == "grant_type=refresh_token&refresh_token=r%26t%3D1&client_id=my%20app&client_secret=p%2Bss%2Fw%3Ard");
	CHECK(r.request.repeat == Repeat::NEVER); // the grant decides otherwise, not the format
	CHECK(r.request.brief);
	CHECK(r.request.max_body_bytes <= (size_t(1) << 20));
	CHECK(r.authorization.empty());
	datazoo::http::ValidateRequest(r.request);
	for (auto secret : {"p+ss/w:rd", "r&t=1"}) {
		CHECK(std::count(r.secrets.begin(), r.secrets.end(), secret) == 1);
	}
}

TEST_CASE("a token request as JSON, with an audience", "[oauth2][provider]") {
	auto site = Site();
	site.format = TokenRequestFormat::JSON;
	site.token_params = {{"audience", "api.example.com"}};
	auto client = Confidential();
	client.secret = "a\"b\\c";
	auto r = MakeTokenRequest(site, client, kRefresh);
	CHECK(r.request.content_type == "application/json");
	CHECK(r.request.body == R"({"grant_type":"refresh_token","refresh_token":"r&t=1","client_id":"my app","client_secret":"a\"b\\c",)"
	                        R"("audience":"api.example.com"})");
}

TEST_CASE("the client may prove itself in a header, not at all, or with an assertion", "[oauth2][provider]") {
	auto site = Site();
	site.client_authentication = ClientAuthentication::BASIC;
	auto r = MakeTokenRequest(site, Confidential(), kRefresh);
	CHECK(r.request.body == "grant_type=refresh_token&refresh_token=r%26t%3D1");
	CHECK(r.authorization == "Basic bXklMjBhcHA6cCUyQnNzJTJGdyUzQXJk"); // my%20app:p%2Bss%2Fw%3Ard
	CHECK(std::count(r.secrets.begin(), r.secrets.end(), "bXklMjBhcHA6cCUyQnNzJTJGdyUzQXJk") == 1);

	site.basic_percent_encoded = false; // for a site that compares the bytes as they come
	r = MakeTokenRequest(site, Confidential(), kRefresh);
	CHECK(r.authorization == "Basic bXkgYXBwOnArc3MvdzpyZA=="); // my app:p+ss/w:rd
	CHECK(std::count(r.secrets.begin(), r.secrets.end(), "bXkgYXBwOnArc3MvdzpyZA==") == 1);

	const auto only_id = "grant_type=refresh_token&refresh_token=r%26t%3D1&client_id=my%20app";
	auto pub = Confidential();
	pub.secret.clear();
	r = MakeTokenRequest(site, pub, kRefresh); // nothing to put into the header
	CHECK(r.request.body == only_id);
	CHECK(r.authorization.empty());
	site.client_authentication = ClientAuthentication::NONE;
	CHECK(MakeTokenRequest(site, pub, kRefresh).request.body == only_id);
	CHECK_THROWS_AS(MakeTokenRequest(site, Confidential(), kRefresh), std::invalid_argument); // a secret that would silently not be used

	int made = 0;
	pub.assertion = [&] { return "jwt" + std::to_string(++made); };
	r = MakeTokenRequest(Site(), pub, {{"grant_type", "client_credentials"}, {"scope", pub.scope}});
	CHECK(r.request.body == "grant_type=client_credentials&scope=read%20write&client_id=my%20app&client_assertion_type="
	                        "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=jwt1");
	CHECK(std::count(r.secrets.begin(), r.secrets.end(), "jwt1") == 1);
}

TEST_CASE("the scope goes along where the site wants it", "[oauth2][provider]") {
	auto site = Site();
	CHECK(MakeTokenRequest(site, Confidential(), kRefresh).request.body.find("scope") == std::string::npos);
	site.scope_in_every_request = true;
	CHECK(MakeTokenRequest(site, Confidential(), kRefresh).request.body.find("&scope=read%20write&") != std::string::npos);
	auto body = MakeTokenRequest(site, Confidential(), {{"grant_type", "client_credentials"}, {"scope", "x"}}).request.body;
	CHECK(body.find("scope=x") != std::string::npos);
	CHECK(body.find("read") == std::string::npos); // once
}

TEST_CASE("a provider that would send secrets in the clear, or a parameter twice, is refused", "[oauth2][provider]") {
	for (auto url : {"http://auth.example.com/token", "http://127.0.0.1.example.com/token", "http://localhost.example.com/token", "ftp://x/",
	                 "", "http://1270.0.1/token"}) {
		INFO(url);
		auto site = Site();
		site.token_url = url;
		CHECK_THROWS_AS(MakeTokenRequest(site, Confidential(), kRefresh), std::invalid_argument);
		site = Site();
		site.authorization_url = url;
		CHECK_THROWS_AS(StartLogin(site, Confidential(), "http://localhost:1/"), std::invalid_argument);
	}
	for (auto url : {"http://localhost:8080/token", "http://127.0.0.1:1/token", "http://[::1]:1/token"}) {
		auto site = Site();
		site.token_url = url;
		CHECK_NOTHROW(MakeTokenRequest(site, Confidential(), kRefresh));
	}
	auto site = Site();
	site.token_params = {{"refresh_token", "x"}};
	CHECK_THROWS_AS(MakeTokenRequest(site, Confidential(), kRefresh), std::invalid_argument);
	site.authorization_params = {{"state", "x"}};
	CHECK_THROWS_AS(StartLogin(site, Confidential(), "http://localhost:1/"), std::invalid_argument);
	auto nobody = Confidential();
	nobody.id.clear();
	CHECK_THROWS_AS(MakeTokenRequest(Site(), nobody, kRefresh), std::invalid_argument);
}

TEST_CASE("the authorization URL carries PKCE, a state and what the provider adds", "[oauth2][provider]") {
	auto site = Site();
	site.authorization_params = {{"audience", "api.example.com"}, {"prompt", "consent"}};
	const auto login = StartLogin(site, Confidential(), "http://localhost:65000/cb");
	CHECK(login.url == "https://auth.example.com/authorize?response_type=code&client_id=my%20app&redirect_uri=http%3A%2F%2Flocalhost%3A65000%2Fcb"
	                   "&state=" + login.state + "&scope=read%20write&code_challenge=" +
	                       erpl_web::OAuth2Utils::GenerateCodeChallengeS256(login.verifier) +
	                       "&code_challenge_method=S256&audience=api.example.com&prompt=consent");
	CHECK(login.redirect_uri == "http://localhost:65000/cb");
	CHECK(login.state.size() >= 22); // 128 bits
	CHECK(login.verifier.size() >= 43);
	CHECK(login.verifier.size() <= 128);
	CHECK(login.url.find(login.verifier) == std::string::npos);
	const auto other = StartLogin(site, Confidential(), "http://localhost:65000/cb");
	CHECK(other.state != login.state);
	CHECK(other.verifier != login.verifier);

	site.pkce = false;
	site.authorization_url += "?tenant=1";
	auto client = Confidential();
	client.scope.clear();
	const auto plain = StartLogin(site, client, "http://localhost:1/");
	CHECK(plain.url.find("https://auth.example.com/authorize?tenant=1&response_type=code&") == 0);
	CHECK(plain.url.find("challenge") == std::string::npos);
	CHECK(plain.url.find("scope") == std::string::npos);
	CHECK(plain.verifier.empty());
}

TEST_CASE("an identity tells logins apart and gives nothing away", "[oauth2][identity]") {
	const LoginParts base = {"authorization_code", "https://a.example.com", "client-1", "read", "login-1", "cert-1"};
	std::vector<LoginParts> all(7, base);
	all[1].provider = "client_credentials";
	all[2].site = "https://b.example.com";
	all[3].client_id = "client-2";
	all[4].scope = "write";
	all[5].login = "login-2";
	all[6].certificate = "";
	auto shifted = base; // the same text, cut elsewhere
	shifted.client_id = "client-1read";
	shifted.scope = "";
	all.push_back(shifted);
	std::set<std::string> keys;
	for (auto &parts : all) {
		const auto key = LoginIdentity(parts);
		CHECK(key.size() == 64);
		CHECK(key.find_first_not_of("0123456789abcdef") == std::string::npos);
		keys.insert(key);
	}
	CHECK(keys.size() == all.size());
	CHECK(LoginIdentity(base) == LoginIdentity(LoginParts(base)));
}
