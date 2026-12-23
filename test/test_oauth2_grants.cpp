#include "datazoo/oauth2/grants.hpp"
#include "http_script.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <atomic>
#include <mutex>
#include <random>
#include <set>
#include <thread>

using namespace datazoo::oauth2;
using namespace script;
using std::chrono::seconds;

namespace {
//! The scripted site, but it also keeps the bodies and can act while a request is under way.
struct TokenSite : Transport {
	FakeClock &clock;
	std::deque<Attempt> answers;
	std::vector<std::string> bodies, authorizations;
	std::vector<Repeat> repeats;
	std::vector<TimePoint> deadlines;
	std::function<void()> during;
	int opened = 0;
	explicit TokenSite(FakeClock &clock) : clock(clock) {
	}
	struct Line : Connection {
		TokenSite &site;
		explicit Line(TokenSite &site) : site(site) {
		}
		Attempt Send(const Request &r, const HeaderList &extra, const Canceller &c) override {
			site.bodies.push_back(r.body);
			site.repeats.push_back(r.repeat);
			site.authorizations.push_back(extra.empty() ? "" : extra[0].second);
			site.deadlines.push_back(c.deadline);
			if (site.during) {
				site.during();
			}
			REQUIRE_FALSE(site.answers.empty()); // a request the test does not expect
			auto a = site.answers.front();
			site.answers.pop_front();
			site.clock.now += a.took;
			return a;
		}
	};
	std::unique_ptr<Connection> Open(const Origin &) override {
		opened++;
		return std::unique_ptr<Connection>(new Line(*this));
	}
	std::string Identity(const Origin &) const override {
		return "tls";
	}
};

Attempt Tokens(const std::string &access, const std::string &refresh = "", int64_t expires_in = 3600) {
	return Answer(200, {},
	              "{\"access_token\":\"" + access + "\",\"expires_in\":" + std::to_string(expires_in) +
	                  (refresh.empty() ? "" : ",\"refresh_token\":\"" + refresh + "\"") + "}");
}
Attempt Refused(const std::string &code, const std::string &description = "no", int status = 400) {
	return Answer(status, {}, "{\"error\":\"" + code + "\",\"error_description\":\"" + description + "\"}");
}

struct Setup {
	FakeClock clock;
	TokenSite site {clock};
	ConnectionPool pool;
	SharedGovernor governor;
	Redactor redactor;
	TokenStore store {256, clock};
	Provider provider;
	Client client;
	Canceller canceller;
	std::string stored = "refresh-1"; // what the product's secret holds
	int stored_asked = 0;
	std::vector<std::string> kept;

	explicit Setup(std::deque<Attempt> answers) {
		site.answers = std::move(answers);
		provider.name = "Example";
		provider.authorization_url = "https://auth.example.com/authorize";
		provider.token_url = "https://auth.example.com/token";
		client.id = "app";
		client.secret = "client-secret";
	}
	TokenAccess Access() {
		TokenAccess access {{site, pool, governor, clock}, &redactor};
		return access;
	}
	RefreshGrant Refresh() {
		return RefreshGrant(
		    Access(), provider, client, store, "login",
		    [this] {
			    stored_asked++;
			    return stored;
		    },
		    [this](const std::string &t) { kept.push_back(t); });
	}
	//! As a scan does it.
	std::string Token(const std::string &rejected = "") {
		auto grant = Refresh();
		return store.AccessToken("login", rejected, canceller, grant);
	}
	LoginError Failure(const std::string &rejected = "") {
		try {
			Token(rejected);
		} catch (LoginError &e) {
			for (auto secret : {"client-secret", "refresh-", "access-"}) {
				CHECK(std::string(e.what()).find(secret) == std::string::npos);
			}
			return e;
		}
		FAIL("no exception");
		throw std::logic_error("unreachable");
	}
	std::vector<std::string> Sent() const { // the refresh tokens
		std::vector<std::string> out;
		for (auto &b : site.bodies) {
			const auto at = b.find("refresh_token=");
			out.push_back(at == std::string::npos ? "" : b.substr(at + 14, b.find('&', at) - at - 14));
		}
		return out;
	}
};
using List = std::vector<std::string>;

struct Lost {
	const char *name;
	Attempt attempt;
};
std::vector<Lost> LostAnswers() {
	return {{"dropped while sending", Fail(Failure::SEND, Sent::MAYBE)},
	        {"dropped after sending", Fail(Failure::RECEIVE, Sent::YES)},
	        {"no answer in time", Fail(Failure::DEADLINE, Sent::YES)},
	        {"answer too large", Fail(Failure::TOO_LARGE, Sent::YES)},
	        {"half an answer", Answer(200, {}, "{\"access_token\":\"access-2\",\"refresh_tok")},
	        {"a gateway gave up", Answer(504, {}, "<html>")},
	        {"an error after it acted", Answer(500)},
	        {"unavailable", Refused("temporarily_unavailable", "busy", 503)}};
}
} // namespace

TEST_CASE("a refresh sends the stored token and keeps the new one", "[oauth2][refresh]") {
	Setup s({Tokens("access-1", "refresh-2"), Tokens("access-2", "refresh-3")});
	CHECK(s.Token() == "access-1");
	CHECK(s.site.bodies[0] == "grant_type=refresh_token&refresh_token=refresh-1&client_id=app&client_secret=client-secret");
	CHECK(s.site.repeats[0] == Repeat::NEVER);
	CHECK(s.kept == List {"refresh-2"});
	CHECK(s.Token() == "access-1");
	CHECK(s.site.bodies.size() == 1);

	CHECK(s.Token("access-1") == "access-2"); // the secret still has the old one: it is written after the statement
	CHECK(s.Sent() == List {"refresh-1", "refresh-2"});
	CHECK(s.kept == List {"refresh-2", "refresh-3"});
	for (auto secret : {"client-secret", "refresh-1", "refresh-2", "access-1", "access-2"}) {
		CHECK(s.redactor.Redact(secret) == "***");
	}
}

TEST_CASE("a site that keeps the refresh token, by silence or by repeating it", "[oauth2][refresh]") {
	Setup s({Tokens("access-1"), Tokens("access-2", "refresh-1"), Tokens("access-3")});
	s.Token();
	s.Token("access-1");
	CHECK(s.Token("access-2") == "access-3");
	CHECK(s.Sent() == List {"refresh-1", "refresh-1", "refresh-1"});
	CHECK(s.kept.empty());
}

TEST_CASE("a refresh whose answer is lost is never sent again and asks for a new login", "[oauth2][refresh]") {
	for (auto &lost : LostAnswers()) {
		INFO(lost.name);
		Setup s({lost.attempt});
		auto e = s.Failure();
		CHECK(e.problem == LoginProblem::LOST);
		CHECK(e.NeedsLogin());
		CHECK(std::string(e.what()).find("a new login is needed") != std::string::npos);
		CHECK(s.site.bodies.size() == 1);
		auto again = s.Failure();
		CHECK(again.problem == LoginProblem::NEEDS_LOGIN);
		CHECK(s.site.bodies.size() == 1);

		// until there is a newer token: a login, perhaps by another process
		s.stored = "refresh-9";
		s.site.answers = {Tokens("access-9", "refresh-10")};
		CHECK(s.Token() == "access-9");
		CHECK(s.Sent() == List {"refresh-1", "refresh-9"});
	}
	Setup s({Fail(Failure::RECEIVE, Sent::YES)});
	CHECK(s.Failure().what() == std::string("the answer of Example to the refresh was lost (it broke), so the refresh token may be used up: "
	                                        "a new login is needed"));
	CHECK(s.Failure().what() == std::string("the last refresh token for Example has been used up or refused: a new login is needed"));
}

TEST_CASE("a refresh is sent again if the site cannot have seen it", "[oauth2][refresh]") {
	Setup s({Fail(Failure::CONNECT, Sent::NO), Fail(Failure::RESOLVE, Sent::NO), Answer(429, {{"retry-after", "7"}}), Tokens("access-1")});
	CHECK(s.Token() == "access-1");
	CHECK(s.Sent() == List(4, "refresh-1"));
	CHECK(s.clock.Slept() == 500 + 1000 + 7000);

	Setup down({});
	for (int i = 0; i < 6; i++) {
		down.site.answers.push_back(Fail(Failure::CONNECT, Sent::NO));
	}
	CHECK(down.Failure().problem == LoginProblem::UNAVAILABLE);
	CHECK(down.site.bodies.size() == 6);
	down.site.answers = {Tokens("access-1")}; // the login is as good as before
	CHECK(down.Token() == "access-1");
}

TEST_CASE("an answer that did not use the refresh token leaves the login alone", "[oauth2][refresh]") {
	for (auto &first : {Refused("invalid_client", "wrong secret client-secret", 401), Answer(403, {}, "<html>"), Answer(404), Answer(302)}) {
		INFO(first.response.status);
		Setup s({first, Tokens("access-1")});
		CHECK_FALSE(s.Failure().NeedsLogin());
		CHECK(s.Token() == "access-1");
		CHECK(s.Sent() == List {"refresh-1", "refresh-1"});
	}
	Setup s({Refused("invalid_client", "wrong secret client-secret", 401)});
	auto e = s.Failure();
	CHECK(e.problem == LoginProblem::REFUSED);
	CHECK(e.error.code == "invalid_client");
	CHECK(e.what() == std::string("Example refused the refresh (invalid_client: wrong secret ***)"));
}

TEST_CASE("a site whose error answers mean that it did not act keeps the login", "[oauth2][refresh]") {
	for (auto &first : {Answer(500), Answer(504, {}, "<html>"), Refused("temporarily_unavailable", "busy", 503), Answer(200, {}, "<html>asleep</html>")}) {
		INFO(first.response.status);
		Setup s({first, Tokens("access-1")});
		s.provider.errors_keep_refresh_token = true;
		CHECK(s.Failure().problem == LoginProblem::UNAVAILABLE);
		CHECK(s.site.bodies.size() == 1); // not sent again by the same call
		CHECK(s.Token() == "access-1");
		CHECK(s.Sent() == List {"refresh-1", "refresh-1"});
	}
	// but not without a whole answer, nor when there were tokens in it
	for (auto &lost : {Fail(Failure::RECEIVE, Sent::YES), Fail(Failure::DEADLINE, Sent::YES), Answer(200, {}, "{\"access_token\":\"access-2\",\"refresh_tok")}) {
		Setup s({lost});
		s.provider.errors_keep_refresh_token = true;
		CHECK(s.Failure().problem == LoginProblem::LOST);
		CHECK(s.Failure().problem == LoginProblem::NEEDS_LOGIN);
		CHECK(s.site.bodies.size() == 1);
	}
}

TEST_CASE("a refused refresh token is looked up once more, then a login is needed", "[oauth2][refresh]") {
	Setup s({Refused("invalid_grant", "expired: refresh-1")});
	auto e = s.Failure();
	CHECK(e.problem == LoginProblem::NEEDS_LOGIN);
	CHECK(e.what() == std::string("Example refused the refresh (invalid_grant: expired: ***): a new login is needed"));
	CHECK(s.stored_asked == 2);
	CHECK(s.Failure().problem == LoginProblem::NEEDS_LOGIN);
	CHECK(s.site.bodies.size() == 1); // known without asking the site again

	Setup raced({Refused("invalid_grant"), Tokens("access-1", "refresh-6")});
	raced.site.during = [&] { raced.stored = "refresh-5"; }; // another process was faster
	CHECK(raced.Token() == "access-1");
	CHECK(raced.Sent() == List {"refresh-1", "refresh-5"});

	Setup twice({Refused("invalid_grant"), Refused("invalid_grant")});
	int n = 1;
	twice.site.during = [&] { twice.stored = "refresh-1" + std::to_string(n++); };
	CHECK(twice.Failure().problem == LoginProblem::NEEDS_LOGIN);
	CHECK(twice.site.bodies.size() == 2); // no endless race

	Setup consent({Refused("interaction_required")});
	CHECK(consent.Failure().NeedsLogin());
}

TEST_CASE("a token that another process has renewed is used before the own old one", "[oauth2][refresh]") {
	Setup s({Tokens("access-1", "refresh-2"), Tokens("access-4", "refresh-5")});
	s.Token();
	s.stored = "refresh-4"; // this process never sent it, so it is newer than refresh-2, which a strict site would take for stolen
	CHECK(s.Token("access-1") == "access-4");
	CHECK(s.Sent() == List {"refresh-1", "refresh-4"});
}

TEST_CASE("a site that never rotates: a refresh is repeated like a read", "[oauth2][refresh]") {
	Setup s({Fail(Failure::RECEIVE, Sent::YES), Answer(503), Tokens("access-1")});
	s.provider.refresh_tokens_rotate = false;
	CHECK(s.Token() == "access-1");
	CHECK(s.site.repeats[0] == Repeat::SAFE);
	CHECK(s.site.bodies.size() == 3);

	Setup surprise({Tokens("access-1", "refresh-2"), Tokens("access-2")});
	surprise.provider.refresh_tokens_rotate = false;
	surprise.Token();
	CHECK(surprise.kept == List {"refresh-2"});
	surprise.Token("access-1");
	CHECK(surprise.Sent() == List {"refresh-1", "refresh-2"}); // the stored one is older

	Setup away({});
	away.provider.refresh_tokens_rotate = false;
	for (int i = 0; i < 6; i++) {
		away.site.answers.push_back(Fail(Failure::RECEIVE, Sent::YES));
	}
	CHECK(away.Failure().problem == LoginProblem::UNAVAILABLE);
	away.site.answers = {Tokens("access-1")};
	CHECK(away.Token() == "access-1");
}

TEST_CASE("a site that never rotates may accept later what it refuses now", "[oauth2][refresh]") {
	Setup s({Refused("invalid_grant", "consent is missing"), Refused("invalid_grant"), Tokens("access-1", "refresh-2")});
	s.provider.refresh_tokens_rotate = false;
	CHECK(s.Failure().NeedsLogin());
	CHECK(s.site.bodies.size() == 1); // but not twice in one call
	CHECK(s.Failure().NeedsLogin());
	CHECK(s.Token() == "access-1"); // an administrator has consented
	CHECK(s.Sent() == List {"refresh-1", "refresh-1", "refresh-1"});

	// the newest token first, one from storage that was never sent before all
	s.site.answers = {Refused("invalid_grant"), Tokens("access-2")};
	CHECK(s.Failure("access-1").NeedsLogin());
	CHECK(s.Sent().back() == "refresh-2");
	CHECK(s.Token("access-1") == "access-2");
	CHECK(s.Sent().back() == "refresh-2");
	s.stored = "refresh-7";
	s.site.answers = {Tokens("access-3")};
	CHECK(s.Token("access-2") == "access-3");
	CHECK(s.Sent().back() == "refresh-7");

	// a login that has left the store starts again with the stored token, although that has been replaced
	Setup forgotten({Tokens("access-1", "refresh-2"), Tokens("access-2")});
	forgotten.provider.refresh_tokens_rotate = false;
	forgotten.Token();
	forgotten.store.Forget("login");
	CHECK(forgotten.Token() == "access-2");
	CHECK(forgotten.Sent() == List {"refresh-1", "refresh-1"});
}

TEST_CASE("stopping a query does not cost the login", "[oauth2][refresh][cancel]") {
	SECTION("before the request") {
		Setup s({Tokens("access-1")});
		s.canceller.stopped = [] { return true; };
		CHECK(s.Failure().problem == LoginProblem::CANCELLED);
		CHECK(s.site.bodies.empty());
		s.canceller.stopped = nullptr;
		CHECK(s.Token() == "access-1");
	}
	SECTION("in the pause after a refusal") {
		Setup s({Answer(429, {{"retry-after", "30"}}), Tokens("access-1")});
		s.canceller.stopped = [&] { return !s.site.bodies.empty(); };
		CHECK(s.Failure().problem == LoginProblem::CANCELLED);
		s.canceller.stopped = nullptr;
		CHECK(s.Token() == "access-1");
	}
	SECTION("while the request is under way: the answer is worth waiting for") {
		Setup s({Tokens("access-1", "refresh-2")});
		bool stop = false;
		s.site.during = [&] { stop = true; };
		s.canceller.stopped = [&] { return stop; };
		CHECK(s.Token() == "access-1");
		CHECK(s.kept == List {"refresh-2"});
	}
}

TEST_CASE("a refresh starts only in time, and then has time for its answer", "[oauth2][refresh][cancel]") {
	Setup s({Tokens("access-1")});
	s.canceller.deadline = s.clock.now + milliseconds(100);
	const auto start = s.clock.now;
	CHECK(s.Token() == "access-1");
	CHECK(s.site.deadlines[0] == start + seconds(60));

	Setup late({});
	late.canceller.deadline = late.clock.now;
	CHECK(late.Failure().problem == LoginProblem::DEADLINE);

	Setup paused({Answer(429, {{"retry-after", "30"}})});
	paused.canceller.deadline = paused.clock.now + seconds(10);
	CHECK(paused.Failure().problem == LoginProblem::UNAVAILABLE); // the 429, not a time-out without a reason
	CHECK(paused.clock.slept.empty());
	paused.site.answers = {Tokens("access-1")};
	paused.canceller.deadline = paused.clock.now + seconds(10);
	CHECK(paused.Failure().problem == LoginProblem::DEADLINE); // the pause is still on
	CHECK(paused.clock.slept.empty());
	paused.canceller.deadline = TimePoint::max();
	CHECK(paused.Token() == "access-1");
}

TEST_CASE("what fails before sending does not cost the login", "[oauth2][refresh]") {
	Setup s({Tokens("access-1")});
	s.client.secret.clear();
	s.client.assertion = []() -> std::string { throw std::runtime_error("no key file"); };
	auto grant = s.Refresh();
	CHECK_THROWS_AS(s.store.AccessToken("login", "", s.canceller, grant), std::runtime_error);
	s.client.assertion = nullptr;
	CHECK(s.Token() == "access-1");

	Setup empty({});
	empty.stored.clear();
	CHECK(empty.Failure().problem == LoginProblem::NEEDS_LOGIN);
}

TEST_CASE("client credentials are repeated like a read", "[oauth2][client-credentials]") {
	Setup s({Fail(Failure::RECEIVE, Sent::YES), Answer(503), Tokens("access-1", "", 0)});
	s.client.scope = "read";
	ClientCredentialsGrant grant(s.Access(), s.provider, s.client);
	auto r = grant.Fetch("", s.canceller);
	CHECK(r.tokens.access_token == "access-1");
	CHECK(r.tokens.expires_in == 1800); // the provider's default
	CHECK_FALSE(r.rotated);
	CHECK(s.site.bodies[2] == "grant_type=client_credentials&scope=read&client_id=app&client_secret=client-secret");
	CHECK(s.site.repeats[0] == Repeat::SAFE);
	CHECK(s.redactor.Redact("access-1") == "***");

	s.provider.client_authentication = ClientAuthentication::BASIC;
	s.site.answers = {Refused("invalid_client", "bad", 401)};
	ClientCredentialsGrant basic(s.Access(), s.provider, s.client);
	try {
		basic.Fetch("", s.canceller);
		FAIL("no exception");
	} catch (LoginError &e) {
		CHECK(e.problem == LoginProblem::REFUSED);
	}
	CHECK(s.site.authorizations.back() == "Basic " + Base64Encode("app:client-secret"));
	CHECK(s.site.bodies.size() == 4); // the same login again would not help
}

TEST_CASE("a grant without a class of its own", "[oauth2][request-token]") {
	Setup s({Answer(503), Tokens("access-1", "", 0)});
	s.provider.client_authentication = ClientAuthentication::ABSENT;
	s.provider.default_lifetime = 3600;
	const Params signed_by_us = {{"grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"}, {"assertion", "signed/secret-text"}};
	auto t = RequestToken(s.Access(), s.provider, Client(), signed_by_us, Repeat::SAFE, s.canceller);
	CHECK(t.access_token == "access-1");
	CHECK(t.expires_in == 3600);
	REQUIRE(s.site.bodies.size() == 2);
	CHECK(s.site.bodies[1] == "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=signed%2Fsecret-text");
	CHECK(s.redactor.Redact("signed/secret-text access-1") == "*** ***");

	// what works once is not sent again after it may have arrived, but after a 429
	s.provider.client_authentication = ClientAuthentication::BODY;
	for (bool lost : {true, false}) {
		s.site.bodies.clear();
		s.site.answers = {lost ? Fail(Failure::RECEIVE, Sent::MAYBE) : Answer(429), Tokens("access-2")};
		const Params code = {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}, {"device_code", "device-secret"}};
		if (lost) {
			try {
				RequestToken(s.Access(), s.provider, s.client, code, Repeat::NEVER, s.canceller);
				FAIL("no exception");
			} catch (LoginError &e) {
				CHECK(e.problem == LoginProblem::LOST);
				CHECK(e.what() == std::string("the answer of Example to the token request was lost (it broke), so it may have worked and does not "
				                              "work twice: a new login is needed"));
			}
		} else {
			CHECK(RequestToken(s.Access(), s.provider, s.client, code, Repeat::NEVER, s.canceller).access_token == "access-2");
		}
		CHECK(s.site.bodies.size() == (lost ? 1 : 2));
	}
	CHECK(s.redactor.Redact("device-secret") == "***");
}

TEST_CASE("a LoginError says what the site answered, with the site's own codes if they are named", "[oauth2][request-token]") {
	auto no_answer = Fail(Failure::TLS, Sent::NO);
	no_answer.distrusted = true;
	Setup s({Refused("gone_client", "x", 401), Refused("gone_client", "no such client", 401), Answer(200, {}, "{}"), no_answer});
	auto failure = [&] {
		try {
			RequestToken(s.Access(), s.provider, s.client, {{"grant_type", "x"}, {"assertion", "secret-1"}}, Repeat::SAFE, s.canceller);
		} catch (LoginError &e) {
			return e;
		}
		return LoginError(LoginProblem::CANCELLED, "no exception");
	};
	CHECK(failure().error.code.empty());
	s.provider.error_codes = {"gone_client"};
	auto e = failure();
	CHECK(e.problem == LoginProblem::REFUSED);
	CHECK(e.status == 401);
	CHECK(e.error.Text() == "gone_client: no such client");
	CHECK(failure().status == 200);
	CHECK(failure().status == 0);
}

TEST_CASE("a judge also decides about answers to token requests", "[oauth2][client-credentials][refresh][judge]") {
	const bool assertion = GENERATE(false, true); // then every repeat is a new request
	auto judge = [](const Attempt &a) { return a.response.status == 500 ? Judgement {Verdict::FAILED, false} : JudgeByStatus(a); };
	Setup s({Answer(500), Answer(500), Tokens("access-1")});
	if (assertion) {
		s.client.assertion = [] { return std::string("signed"); };
	}
	auto access = s.Access();
	access.policy.judge = judge;
	ClientCredentialsGrant grant(access, s.provider, s.client);
	CHECK(grant.Fetch("", s.canceller).tokens.access_token == "access-1");
	CHECK(s.site.bodies.size() == 3);
	CHECK(s.clock.Slept() == 1500);

	Setup rotating({Answer(500), Tokens("access-1")}); // FAILED does not allow a second use
	auto rotating_access = rotating.Access();
	rotating_access.policy.judge = judge;
	RefreshGrant refresh(rotating_access, rotating.provider, rotating.client, rotating.store, "login", [] { return std::string("refresh-1"); }, nullptr);
	CHECK_THROWS_AS(refresh.Fetch("", rotating.canceller), LoginError);
	CHECK(rotating.site.bodies.size() == 1);
}

TEST_CASE("a token may come over the connection that the login's requests use next", "[oauth2][client-credentials][pool]") {
	Setup s({Tokens("access-1"), Answer(200)});
	struct Api : Authenticator {
		Origin origin = ParseUrl("https://auth.example.com").origin;
		const Origin &For() const override {
			return origin;
		}
		std::string Authorization(const std::string &, const Canceller &) override {
			return "Bearer access-1";
		}
		std::string Identity() const override {
			return "login";
		}
	} api;
	auto access = s.Access();
	access.identity = "login";
	ClientCredentialsGrant(access, s.provider, s.client).Fetch("", s.canceller);
	CHECK(s.pool.Idle() == 1);
	Exchange(access.parts, Request::Make("GET", ParseUrl("https://auth.example.com/data")), s.canceller, Policy(), &api).Run();
	CHECK(s.site.opened == 1);
	CHECK(s.site.authorizations[0].empty()); // the identity is not a header
}

TEST_CASE("only the caller's own lack of time counts as its deadline", "[oauth2][client-credentials][cancel]") {
	for (int left : {10, 100}) {
		Setup s({Fail(Failure::DEADLINE, Sent::YES)});
		s.canceller.deadline = s.clock.now + seconds(left); // the request itself gets 60
		ClientCredentialsGrant grant(s.Access(), s.provider, s.client);
		try {
			grant.Fetch("", s.canceller);
			FAIL("no exception");
		} catch (LoginError &e) { // DEADLINE makes a waiting query take over, UNAVAILABLE ends its wait too
			CHECK(e.problem == (left < 60 ? LoginProblem::DEADLINE : LoginProblem::UNAVAILABLE));
		}
	}
}

TEST_CASE("an assertion works once: every repeat has a new one", "[oauth2][client-credentials]") {
	Setup s({Fail(Failure::RECEIVE, Sent::YES), Answer(503), Answer(429), Tokens("access-1")});
	int made = 0;
	s.client.secret.clear();
	s.client.assertion = [&] { return "assertion-" + std::to_string(++made); };
	ClientCredentialsGrant grant(s.Access(), s.provider, s.client);
	CHECK(grant.Fetch("", s.canceller).tokens.access_token == "access-1");
	REQUIRE(s.site.bodies.size() == 4);
	for (size_t i = 0; i < 4; i++) {
		CHECK(s.site.bodies[i].find("client_assertion=assertion-" + std::to_string(i + 1)) != std::string::npos);
		CHECK(s.site.repeats[i] == Repeat::NEVER);
	}
}

TEST_CASE("a code is exchanged once", "[oauth2][code]") {
	Setup s({Tokens("access-1", "refresh-1")});
	const auto login = StartLogin(s.provider, s.client, "http://localhost:1/");
	auto t = ExchangeCode(s.Access(), s.provider, s.client, login, "the-code", s.canceller);
	CHECK(t.access_token == "access-1");
	CHECK(t.refresh_token == "refresh-1");
	CHECK(s.site.bodies[0] == "grant_type=authorization_code&code=the-code&redirect_uri=http%3A%2F%2Flocalhost%3A1%2F&code_verifier=" +
	                              login.verifier + "&client_id=app&client_secret=client-secret");
	CHECK(s.site.repeats[0] == Repeat::NEVER);

	for (auto &lost : LostAnswers()) {
		INFO(lost.name);
		s.site.bodies.clear();
		s.site.answers = {lost.attempt};
		try {
			ExchangeCode(s.Access(), s.provider, s.client, login, "the-code", s.canceller);
			FAIL("no exception");
		} catch (LoginError &e) {
			CHECK(e.problem == LoginProblem::LOST);
		}
		CHECK(s.site.bodies.size() == 1);
		s.clock.now += seconds(60); // a throttled site's pause
	}
	s.site.answers = {Refused("invalid_grant", "code the-code, verifier " + login.verifier.substr(20, 60))};
	try {
		ExchangeCode(s.Access(), s.provider, s.client, login, "the-code", s.canceller);
		FAIL("no exception");
	} catch (LoginError &e) {
		CHECK(e.problem == LoginProblem::NEEDS_LOGIN);
		CHECK(e.what() == std::string("Example refused the login (invalid_grant: code ***, verifier ***): a new login is needed"));
	}
	s.provider.pkce = false;
	s.site.answers = {Tokens("access-1")};
	ExchangeCode(s.Access(), s.provider, s.client, StartLogin(s.provider, s.client, "http://localhost:1/"), "the-code", s.canceller);
	CHECK(s.site.bodies.back().find("code_verifier") == std::string::npos);
}

namespace {
//! A strict site: a refresh token works once, and a second use ends the login.
struct StrictSite : Transport {
	std::mutex lock;
	std::mt19937 random {7};
	std::string live = "r0";
	std::set<std::string> used;
	int reused = 0, issued = 0;
	struct Line : Connection {
		StrictSite &site;
		explicit Line(StrictSite &site) : site(site) {
		}
		Attempt Send(const Request &r, const HeaderList &, const Canceller &) override {
			std::lock_guard<std::mutex> guard(site.lock);
			const auto dice = site.random() % 10;
			if (dice == 0) {
				return Fail(Failure::CONNECT, Sent::NO);
			}
			if (dice == 1) {
				return Answer(429, {{"retry-after", "0"}});
			}
			const auto at = r.body.find("refresh_token=r") + 14;
			const auto token = r.body.substr(at, r.body.find('&', at) - at);
			if (!site.used.insert(token).second || token != site.live) {
				site.reused++;
				return Refused("invalid_grant");
			}
			site.live = "r" + std::to_string(++site.issued);
			return Tokens("a" + std::to_string(site.issued), site.live);
		}
	};
	std::unique_ptr<Connection> Open(const Origin &) override {
		return std::unique_ptr<Connection>(new Line(*this));
	}
	std::string Identity(const Origin &) const override {
		return "";
	}
};
} // namespace

TEST_CASE("many threads never use a refresh token twice", "[oauth2][refresh][threads]") {
	StrictSite site;
	ConnectionPool pool;
	SharedGovernor governor;
	TokenStore store;
	Provider provider;
	provider.token_url = "https://auth.example.com/token";
	Client client;
	client.id = "app";
	TokenAccess access {{site, pool, governor, Clock::System()}};
	access.policy.first_delay = milliseconds(1);
	access.policy.max_retries = 50;
	std::mutex secret_lock;
	std::string secret = "r0";
	std::atomic<int> failed {0};
	std::vector<std::thread> threads;
	for (int i = 0; i < 8; i++) {
		threads.emplace_back([&] {
			RefreshGrant grant(
			    access, provider, client, store, "login",
			    [&] {
				    std::lock_guard<std::mutex> guard(secret_lock);
				    return secret;
			    },
			    [&](const std::string &t) {
				    std::lock_guard<std::mutex> guard(secret_lock);
				    secret = t;
			    });
			std::string token;
			for (int k = 0; k < 10; k++) {
				try {
					token = store.AccessToken("login", token, Canceller(), grant);
				} catch (LoginError &) {
					failed++;
				}
			}
		});
	}
	for (auto &t : threads) {
		t.join();
	}
	CHECK(failed == 0);
	CHECK(site.reused == 0);
	CHECK(site.issued >= 10);
}
