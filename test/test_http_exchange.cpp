#include "http_script.hpp"

#include <catch2/catch_test_macros.hpp>

#include <set>

using namespace script;

namespace {
struct Login : Authenticator {
	Origin origin = ParseUrl("https://api.example.com").origin;
	std::vector<std::string> tokens {"old", "new"};
	std::vector<std::string> rejected;
	size_t at = 0;
	const Origin &For() const override {
		return origin;
	}
	std::string Authorization(const std::string &bad, const Canceller &) override {
		if (!bad.empty()) {
			rejected.push_back(bad);
			at = std::min(at + 1, tokens.size() - 1);
		}
		return tokens[at];
	}
	std::string Identity() const override {
		return "user";
	}
};
Request With(Repeat repeat, const std::string &method = "POST") {
	auto r = World::Ask(method);
	r.repeat = repeat;
	return r;
}
} // namespace

TEST_CASE("an answer ends the exchange, whatever its status", "[http][exchange]") {
	for (int status : {200, 204, 301, 400, 403, 404, 409, 500, 501}) {
		World w({Answer(status, {}, "body")});
		auto o = w.Run();
		CHECK(o.attempt.response.status == status);
		CHECK(o.attempt.response.body == "body");
		CHECK(o.attempts == 1);
		CHECK(w.clock.slept.empty());
		CHECK(w.governor.governor.InFlight() == 0);
	}
}

TEST_CASE("a read is repeated after a drop and after 429, 502, 503, 504", "[http][exchange]") {
	for (auto &first : {Fail(Failure::RESOLVE, Sent::NO), Fail(Failure::CONNECT, Sent::NO), Fail(Failure::SEND, Sent::MAYBE),
	                    Fail(Failure::RECEIVE, Sent::YES), Answer(429), Answer(502), Answer(503), Answer(504)}) {
		World w({first, Answer(200)});
		auto o = w.Run();
		INFO(first.response.status << " " << static_cast<int>(first.failure));
		CHECK(o.attempt.response.status == 200);
		CHECK(o.attempts == 2);
		CHECK(w.clock.Slept() >= 500);
	}
}

TEST_CASE("a write is repeated only if the server cannot have acted", "[http][exchange]") {
	for (auto &first : {Fail(Failure::RESOLVE, Sent::NO), Fail(Failure::CONNECT, Sent::NO), Answer(429)}) {
		World w({first, Answer(201)});
		CHECK(w.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempts == 2);
	}
	for (auto &first : {Fail(Failure::SEND, Sent::MAYBE), Fail(Failure::RECEIVE, Sent::YES), Answer(502), Answer(503), Answer(504)}) {
		World w({first, Answer(201)});
		auto o = w.Run(With(Repeat::NOT_PROCESSED_ONLY));
		INFO(first.response.status << " " << static_cast<int>(first.failure));
		CHECK(o.attempts == 1);
		CHECK(o.attempt.sent == first.sent);
		CHECK(w.site.sent.size() == 1);
	}
}

TEST_CASE("a single-use request goes out once, on a connection of its own", "[http][exchange]") {
	for (auto &first : {Fail(Failure::CONNECT, Sent::NO), Fail(Failure::RECEIVE, Sent::YES), Answer(429), Answer(503)}) {
		World w({Answer(200), first, Answer(200)});
		w.Run(); // leaves an idle connection
		auto o = w.Run(With(Repeat::NEVER));
		CHECK(o.attempts == 1);
		CHECK(w.site.sent.size() == 2);
		CHECK(w.site.sent[1].connection == 2);
	}
}

TEST_CASE("a request whose failures the caller handles may use a kept connection, and every failure is handed back", "[http][exchange][pool]") {
	auto part = With(Repeat::NEVER);
	part.pooled = true;
	for (auto &first : {Fail(Failure::RECEIVE, Sent::MAYBE), Fail(Failure::SEND, Sent::NO), Fail(Failure::CONNECT, Sent::NO), Answer(429), Answer(503)}) {
		World w({Answer(200), Answer(308), first, Answer(200)});
		w.Run(); // leaves an idle connection
		CHECK(w.Run(part).attempt.response.status == 308);
		auto o = w.Run(part);
		CHECK(o.attempts == 1);
		CHECK(o.attempt.failure == first.failure);
		CHECK(o.attempt.response.status == first.response.status);
		REQUIRE(w.site.sent.size() == 3);
		CHECK(w.site.sent[1].connection == 1);
		CHECK(w.site.sent[2].connection == 1);
		CHECK_FALSE(w.site.sent[2].cancellable); // still a write
	}
}

TEST_CASE("only reads reuse connections", "[http][exchange][pool]") {
	World w({Answer(200)});
	w.Run();
	w.Run();
	w.Run(With(Repeat::NOT_PROCESSED_ONLY));
	w.Run();
	REQUIRE(w.site.sent.size() == 4);
	CHECK(w.site.sent[1].connection == 1);
	CHECK(w.site.sent[2].connection == 2);
	CHECK(w.site.sent[3].connection == 1);
	CHECK(w.site.closed == 1); // the write's
}

TEST_CASE("a connection the site closed while idle does not count as an attempt", "[http][exchange][pool]") {
	World w({Answer(200), Fail(Failure::RECEIVE, Sent::MAYBE), Answer(200)});
	w.policy.max_retries = 0;
	w.Run();
	auto o = w.Run();
	CHECK(o.attempt.response.status == 200);
	CHECK(o.attempts == 1);
	CHECK(w.clock.slept.empty());
	CHECK(w.site.sent[2].connection == 2);
}

TEST_CASE("a time-out on a reused connection does count", "[http][exchange][pool]") {
	World w({Answer(200), Fail(Failure::RECEIVE, Sent::YES, 30000), Answer(200)});
	w.policy.max_retries = 0;
	w.Run();
	CHECK(w.Run().attempt.failure == Failure::RECEIVE);
}

TEST_CASE("a short time-out on a reused connection is not taken for one that was closed while idle", "[http][exchange][pool]") {
	auto late = Fail(Failure::RECEIVE, Sent::MAYBE, 200);
	late.timed_out = true;
	World w({Answer(200), late, Answer(200)});
	w.policy.max_retries = 0;
	w.Run();
	CHECK(w.Run().attempt.failure == Failure::RECEIVE);
	CHECK(w.site.sent.size() == 2);
}

TEST_CASE("a request that costs money is not lost more often than allowed", "[http][exchange][pool]") {
	const auto lost = Fail(Failure::RECEIVE, Sent::MAYBE);
	SECTION("on a reused connection") {
		World w({Answer(200), lost, lost, Answer(200)});
		w.policy.most_lost = 2;
		w.Run();
		CHECK(w.Run().attempt.failure == Failure::RECEIVE);
		CHECK(w.site.sent.size() == 3); // it was sent again at once, and that was the repeat
	}
	SECTION("not once more") {
		World w({Answer(200), lost, Answer(200)});
		w.policy.most_lost = 1;
		w.Run();
		CHECK(w.Run().attempt.failure == Failure::RECEIVE);
		CHECK(w.site.sent.size() == 2);
	}
	SECTION("other reasons do not count") {
		World w({Fail(Failure::CONNECT, Sent::NO), Answer(429), lost, Answer(503), Fail(Failure::SEND, Sent::NO), Answer(200)});
		w.policy.most_lost = 2;
		CHECK(w.Run().attempt.response.status == 200);
	}
	SECTION("answers in between do not make up for it") {
		World w({lost, Answer(429), lost, Answer(200)});
		w.policy.most_lost = 2;
		CHECK(w.Run().attempt.failure == Failure::RECEIVE);
		CHECK(w.site.sent.size() == 3);
	}
}

TEST_CASE("a connection that must not be reused is closed", "[http][exchange][pool]") {
	auto last = Answer(200);
	last.reusable = false;
	World w({last});
	w.Run();
	CHECK(w.site.closed == 1);
	CHECK(w.pool.Idle() == 0);
}

TEST_CASE("retries end, with the last answer", "[http][exchange]") {
	World w({Answer(503)});
	w.policy.max_retries = 3;
	auto o = w.Run();
	CHECK(o.attempts == 4);
	CHECK(o.attempt.response.status == 503);
}

TEST_CASE("delays double up to a limit", "[http][exchange]") {
	World w({Answer(502)});
	w.policy.max_retries = 8;
	w.Run();
	CHECK(w.clock.Slept() == 500 + 1000 + 2000 + 4000 + 8000 + 16000 + 30000 + 30000);
}

TEST_CASE("Retry-After is obeyed, as seconds and as a date, up to a limit", "[http][exchange]") {
	World a({Answer(429, {{"retry-after", "7"}}), Answer(200)});
	a.Run();
	CHECK(a.clock.Slept() == 7000);
	World b({Answer(503, {{"retry-after", "Tue, 14 Nov 2023 22:13:32 GMT"}}), Answer(200)}); // 12 s after the clock's time
	b.Run();
	CHECK(b.clock.Slept() == 12000);
	World c({Answer(429, {{"retry-after", "86400"}}), Answer(200)});
	c.Run();
	CHECK(c.clock.Slept() == 60000);

	CHECK(ParseRetryAfter("0", 0).count() == 0);
	CHECK(ParseRetryAfter("Tue, 14 Nov 2023 22:13:19 GMT", 1700000000).count() == 0); // past
	for (auto bad : {"", "-1", "1.5", "soon", "7 s", "99999999999999999999", "Tue, 99 Nov 2023 22:13:19 GMT"}) {
		INFO(bad);
		CHECK(ParseRetryAfter(bad, 0).count() < 0);
	}
}

TEST_CASE("a throttled site pauses every request to it", "[http][exchange][governor]") {
	World w({Answer(429, {{"retry-after", "5"}}), Answer(200)});
	w.policy.max_retries = 0;
	CHECK(w.Run().attempt.response.status == 429);
	CHECK(w.Run().attempt.response.status == 200); // another request
	CHECK(w.clock.Slept() == 5000);
}

TEST_CASE("a TLS handshake that failed is repeated twice at most, whatever the request does", "[http][exchange]") {
	const auto failed = Fail(Failure::TLS, Sent::NO);
	auto refused = failed;
	refused.distrusted = true;
	for (auto repeat : {Repeat::SAFE, Repeat::IDEMPOTENT, Repeat::NOT_PROCESSED_ONLY}) {
		World once({failed, Answer(200)});
		CHECK(once.Run(With(repeat)).attempts == 2);
		World ever({failed});
		ever.policy.max_retries = 10;
		const auto o = ever.Run(With(repeat));
		CHECK(o.attempts == 3);
		CHECK(o.attempt.failure == Failure::TLS);
		World untrusted({refused, Answer(200)});
		CHECK(untrusted.Run(With(repeat)).attempts == 1);
		World not_at_all({failed, Answer(200)});
		not_at_all.policy.max_retries = 0;
		CHECK(not_at_all.Run(With(repeat)).attempts == 1);
	}
	World never({failed, Answer(200)});
	CHECK(never.Run(With(Repeat::NEVER)).attempts == 1);
	World mixed({failed, Answer(503), failed, Answer(503), failed, Answer(200)});
	mixed.policy.max_retries = 10;
	CHECK(mixed.Run().attempts == 5);
}

TEST_CASE("what cannot get better is not repeated", "[http][exchange]") {
	for (auto f : {Failure::TOO_LARGE, Failure::SINK}) {
		World w({Fail(f, Sent::NO), Answer(200)});
		auto o = w.Run();
		CHECK(o.attempts == 1);
		CHECK(o.attempt.failure == f);
	}
	World touched({[] {
		               auto a = Fail(Failure::RECEIVE, Sent::YES);
		               a.sink_touched = true; // the caller already has the first part
		               return a;
	               }(),
	               Answer(200)});
	CHECK(touched.Run().attempts == 1);
	World heavy({Answer(504), Answer(200)});
	heavy.policy.give_up = [](const Attempt &a, int) { return a.response.status == 504; };
	CHECK(heavy.Run().attempts == 1);
}

TEST_CASE("a user can stop a read in any wait, a write only before it goes out", "[http][exchange][cancel]") {
	int asked = 0;
	World w({Answer(503)});
	w.canceller.stopped = [&] { return ++asked > 3; };
	CHECK(w.Run().attempt.failure == Failure::CANCELLED);
	for (auto t : w.clock.slept) {
		CHECK(t <= 10); // no wait that does not ask
	}

	World before({Answer(200)});
	before.canceller.stopped = [] { return true; };
	auto o = before.Run(With(Repeat::NOT_PROCESSED_ONLY));
	CHECK(o.attempt.failure == Failure::CANCELLED);
	CHECK(o.attempt.sent == Sent::NO);
	CHECK(before.site.sent.empty());

	World refused({Answer(429), Answer(200)});
	refused.canceller.stopped = [&] { return !refused.site.sent.empty(); };
	o = refused.Run(With(Repeat::NOT_PROCESSED_ONLY));
	CHECK(o.attempt.failure == Failure::CANCELLED);
	CHECK(o.attempt.sent == Sent::NO); // the site has said that it did nothing

	World write({Answer(200)});
	write.canceller.stopped = [] { return false; };
	write.Run(With(Repeat::NOT_PROCESSED_ONLY));
	write.Run();
	CHECK_FALSE(write.site.sent[0].cancellable); // a write that may have arrived is worth its answer
	CHECK(write.site.sent[1].cancellable);
}

TEST_CASE("a request can be left when the user stops it, and is not sent twice for that", "[http][exchange][cancel]") {
	for (auto repeat : {Repeat::NOT_PROCESSED_ONLY, Repeat::NEVER, Repeat::IDEMPOTENT}) {
		World w({Fail(Failure::CANCELLED, Sent::MAYBE), Answer(200)});
		w.canceller.stopped = [] { return false; };
		auto r = With(repeat);
		r.leave_when_stopped = true;
		auto o = w.Run(r);
		CHECK(w.site.sent[0].cancellable);
		CHECK(o.attempts == 1);
		CHECK(o.attempt.failure == Failure::CANCELLED);
		CHECK(o.attempt.sent == Sent::MAYBE); // the server may have acted
	}
}

TEST_CASE("a deadline ends the waiting, not only the sending", "[http][exchange][cancel]") {
	World w({Answer(429, {{"retry-after", "30"}}), Answer(200)});
	w.canceller.deadline = w.clock.now + std::chrono::seconds(10);
	auto o = w.Run();
	CHECK(o.attempt.response.status == 429); // the answer there is, not a time-out without a reason
	CHECK(w.clock.slept.empty());

	World paused({Answer(200)});
	Governor::Permit p;
	int64_t wait;
	REQUIRE(paused.governor.governor.TryAcquire(0, p, wait));
	paused.governor.governor.Release(p, Governor::Outcome::THROTTLED, paused.clock.now.time_since_epoch() / milliseconds(1), 30000);
	paused.canceller.deadline = paused.clock.now + std::chrono::seconds(10);
	auto late = paused.Run();
	CHECK(late.attempt.failure == Failure::DEADLINE);
	CHECK(late.attempt.sent == Sent::NO);
}

TEST_CASE("a request waits for a pause no longer than its caller allows", "[http][exchange][governor]") {
	World w({Answer(429, {{"retry-after", "5"}}), Answer(200)});
	w.policy.longest_wait = milliseconds(1000);
	auto own = w.Run();
	CHECK(own.attempt.response.status == 429);
	auto other = w.Run(); // the pause that the first one ran into
	CHECK(other.attempt.failure == Failure::DEADLINE);
	CHECK(other.attempt.sent == Sent::NO);
	CHECK(other.attempt.error == "api.example.com asked for a pause of 5 s, which is longer than the 1 s allowed");
	CHECK(w.clock.slept.empty());
	w.policy.longest_wait = milliseconds(5000);
	CHECK(w.Run().attempt.response.status == 200);

	World full({Answer(200)}); // all permits are out
	Governor::Permit p;
	int64_t wait;
	REQUIRE(full.governor.governor.TryAcquire(0, p, wait));
	full.policy.longest_wait = milliseconds(1000);
	auto late = full.Run();
	CHECK(late.attempt.failure == Failure::DEADLINE);
	CHECK(late.attempt.error == "it was not this request's turn within 1 s: too many others to api.example.com");
	CHECK(full.clock.Slept() <= 1000);
	CHECK(full.clock.Slept() >= 900);
}

TEST_CASE("a request at once waits for no pause and changes none", "[http][exchange][governor]") {
	World w({Answer(429, {{"retry-after", "30"}}), Answer(204), Answer(429, {{"retry-after", "60"}}), Answer(200)});
	w.policy.max_retries = 0;
	w.Run();
	w.policy.at_once = true;
	CHECK(w.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempt.response.status == 204);
	CHECK(w.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempt.response.status == 429);
	CHECK(w.clock.slept.empty());
	CHECK(w.governor.governor.InFlight() == 0);
	w.policy.at_once = false;
	CHECK(w.Run().attempt.response.status == 200);
	CHECK(w.clock.Slept() <= 30000);
}

TEST_CASE("Advance never sleeps and does one attempt at a time", "[http][exchange]") {
	World w({Answer(503), Answer(200)});
	Exchange e({w.site, w.pool, w.governor, w.clock}, World::Ask(), w.canceller, w.policy);
	auto step = e.Advance();
	CHECK_FALSE(step.done);
	CHECK(w.site.sent.size() == 1);
	CHECK(step.due == w.clock.now + milliseconds(500));
	CHECK_FALSE(e.Advance().done); // too early: nothing is sent
	CHECK(w.site.sent.size() == 1);
	CHECK(w.governor.governor.InFlight() == 0); // nor held while waiting
	w.clock.now = step.due;
	CHECK(e.Advance().done);
	CHECK(e.Take().attempts == 2);
	CHECK(w.clock.slept.empty());
}

TEST_CASE("a login goes to its own origin only", "[http][exchange][login]") {
	Login login;
	World w({Answer(200)});
	w.login = &login;
	w.Run();
	CHECK(w.site.sent[0].Authorization() == "old");
	for (auto url : {"https://files.example.com/items", "http://api.example.com/items", "https://api.example.com:8443/items"}) {
		w.Run(Request::Make("GET", ParseUrl(url)));
		CHECK(w.site.sent.back().Authorization().empty());
	}
}

TEST_CASE("a token with a line break is an error that says so", "[http][exchange][login]") {
	const std::string broken = "Bearer secret\r\nX-Other: 1";
	for (auto tokens : {std::vector<std::string> {broken}, std::vector<std::string> {"old", broken}}) {
		Login login;
		login.tokens = tokens;
		World w({Answer(401), Answer(200)});
		w.login = &login;
		std::string error;
		try {
			w.Run();
		} catch (const std::invalid_argument &e) {
			error = e.what();
		}
		CHECK(error == "the login contains a line break or another control character");
		CHECK(w.site.sent.size() == tokens.size() - 1); // it was not sent
	}
}

TEST_CASE("a refused token is replaced once, for reads", "[http][exchange][login]") {
	Login login;
	World w({Answer(401), Answer(200)});
	w.login = &login;
	auto o = w.Run();
	CHECK(o.attempt.response.status == 200);
	CHECK(login.rejected == std::vector<std::string> {"old"});
	CHECK(w.site.sent[1].Authorization() == "new");
	CHECK(w.clock.slept.empty());

	Login bad;
	World always({Answer(401)});
	always.login = &bad;
	CHECK(always.Run().attempt.response.status == 401);
	CHECK(always.site.sent.size() == 2);

	Login fixed;
	fixed.tokens = {"same"};
	World same({Answer(401)});
	same.login = &fixed;
	same.Run();
	CHECK(same.site.sent.size() == 1); // no better one: not asked again

	Login write_login;
	World write({Answer(401), Answer(200)});
	write.login = &write_login;
	CHECK(write.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempt.response.status == 401);
	CHECK(write.site.sent.size() == 1);
}

TEST_CASE("two logins never share a connection", "[http][exchange][pool][login]") {
	struct Other : Login {
		std::string Identity() const override {
			return "other";
		}
	} other;
	Login login;
	World w({Answer(200)});
	w.login = &login;
	w.Run();
	w.login = &other;
	w.Run();
	w.login = nullptr;
	w.Run();
	w.login = &login;
	w.Run();
	CHECK(w.site.sent[1].connection == 2);
	CHECK(w.site.sent[2].connection == 3);
	CHECK(w.site.sent[3].connection == 1);
}

TEST_CASE("a login that fails gives nothing away and holds no permit", "[http][exchange][login]") {
	struct Broken : Login {
		std::string Authorization(const std::string &, const Canceller &) override {
			throw std::runtime_error("needs a new login");
		}
	} broken;
	World w({Answer(200)});
	w.login = &broken;
	CHECK_THROWS_AS(w.Run(), std::runtime_error);
	CHECK(w.site.sent.empty());
	CHECK(w.governor.governor.InFlight() == 0);
}

TEST_CASE("a pool gives a connection to its key only, and drops old ones", "[http][pool]") {
	FakeClock clock;
	FakeSite site(clock);
	auto origin = ParseUrl("https://h").origin;
	ConnectionPool::Limits limits;
	limits.idle_connections = 2;
	int64_t process = 1;
	ConnectionPool pool(limits, [&] { return process; });
	auto now = clock.now;
	auto put = [&](const std::string &key) { pool.Return(key, {site.Open(origin), now}, now); };
	put("a");
	CHECK_FALSE(pool.Take("b", now).connection);
	CHECK(pool.Take("a", now).connection);
	CHECK_FALSE(pool.Take("a", now).connection);
	put("a");
	put("a");
	put("a"); // one too many
	CHECK(pool.Idle() == 2);
	CHECK_FALSE(pool.Take("a", now + std::chrono::seconds(31)).connection); // idle too long
	CHECK(pool.Idle() == 0);
	auto old = now - std::chrono::minutes(6);
	pool.Return("a", {site.Open(origin), old}, now); // open too long
	CHECK(pool.Idle() == 0);

	SECTION("after a fork the parent's connections are neither used nor closed") {
		put("a");
		auto closed = site.closed;
		process = 2;
		CHECK_FALSE(pool.Take("a", now).connection);
		CHECK(pool.Idle() == 0);
		CHECK(site.closed == closed);
		put("a");
		CHECK(pool.Take("a", now).connection);
	}
}

TEST_CASE("every attempt is reported, also the ones that are repeated", "[http][exchange]") {
	World w({Answer(429), Fail(Failure::RECEIVE, Sent::YES), Answer(200)});
	std::vector<std::pair<std::string, int>> seen;
	w.policy.observe = [&](const Request &r, const Attempt &a) { seen.emplace_back(r.target, a.response.status); };
	w.Run();
	CHECK(seen == std::vector<std::pair<std::string, int>> {{"/items?a=1", 429}, {"/items?a=1", 0}, {"/items?a=1", 200}});
}

TEST_CASE("an attempt on a connection that was closed while idle is reported too", "[http][exchange]") {
	World w({Answer(200), Fail(Failure::RECEIVE, Sent::MAYBE), Answer(200)});
	int seen = 0;
	w.policy.observe = [&](const Request &, const Attempt &) { seen++; };
	w.Run();
	auto o = w.Run();
	CHECK(o.attempts == 1);
	CHECK(seen == 3);
}

TEST_CASE("the outcome names the permit of the last attempt, for Governor::Slow", "[http][exchange][governor]") {
	World w({Answer(429), Answer(200)});
	w.governor.governor.AddScan(8);
	const auto permit = w.Run().permit;
	Governor::Permit now;
	int64_t wait = 0;
	REQUIRE(w.governor.governor.TryAcquire(1000000000, now, wait));
	CHECK(now.epoch > 0); // the 429
	CHECK(permit.epoch == now.epoch);
}

TEST_CASE("the caller may judge an answer: what a repeat could change", "[http][exchange][judge]") {
	// 500 is worth a repeat here, 503 a refusal if it names a time, "BUSY" in the body a throttle whatever the status
	auto judge = [](const Attempt &a) {
		const auto &r = a.response;
		if (r.body == "BUSY" || (r.status == 503 && !r.Header("retry-after").empty())) {
			return Judgement {Verdict::REFUSED, true};
		}
		return r.status >= 500 ? Judgement {Verdict::FAILED, false} : JudgeByStatus(a);
	};
	struct Case {
		Attempt answer;
		int read, write;
	};
	for (auto &c : {Case {Answer(500), 2, 1}, Case {Answer(503), 2, 1}, Case {Answer(503, {{"retry-after", "1"}}), 2, 2},
	                Case {Answer(400, {}, "BUSY"), 2, 2}, Case {Answer(429), 2, 2}, Case {Answer(404), 1, 1}}) {
		INFO(c.answer.response.status << " " << c.answer.response.body);
		World read({c.answer, Answer(200)});
		read.policy.judge = judge;
		CHECK(read.Run().attempts == c.read);
		World write({c.answer, Answer(200)});
		write.policy.judge = judge;
		CHECK(write.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempts == c.write);
		World once({c.answer, Answer(200)});
		once.policy.judge = judge;
		CHECK(once.Run(With(Repeat::NEVER)).attempts == 1);
	}

	World enough({Answer(503), Answer(200)});
	enough.policy.judge = [](const Attempt &) { return Judgement(); };
	CHECK(enough.Run().attempt.response.status == 503);
}

TEST_CASE("without a judge the status decides", "[http][exchange][judge]") {
	for (int status = 200; status < 600; status++) {
		const auto j = JudgeByStatus(Answer(status));
		INFO(status);
		CHECK(j.throttled == (status == 429 || status == 503));
		CHECK((j.verdict == Verdict::REFUSED) == (status == 429));
		CHECK((j.verdict == Verdict::FAILED) == (status == 502 || status == 503 || status == 504));
	}
}

TEST_CASE("a refusal may concern the request only and spare the site", "[http][exchange][judge][governor]") {
	const auto refused = Answer(429, {{"retry-after", "5"}});
	for (bool site_wide : {true, false}) {
		INFO(site_wide);
		World w({refused, Answer(200)});
		w.governor.governor.AddScan(8);
		w.policy.judge = [site_wide](const Attempt &a) {
			auto j = JudgeByStatus(a);
			j.throttled = j.throttled && site_wide;
			return j;
		};
		Exchange limited({w.site, w.pool, w.governor, w.clock}, With(Repeat::NOT_PROCESSED_ONLY), w.canceller, w.policy);
		const auto step = limited.Advance();
		CHECK(step.due == w.clock.now + std::chrono::seconds(5)); // it waits itself in both cases
		CHECK(w.governor.governor.Limit() == (site_wide ? 1 : 8));
		Governor::Permit permit;
		int64_t wait = 0;
		CHECK(w.governor.governor.TryAcquire(w.clock.now.time_since_epoch() / milliseconds(1), permit, wait) == !site_wide);
	}
}

TEST_CASE("an idempotent write is repeated and pooled like a read, but waited for once it is out", "[http][exchange][idempotent]") {
	for (auto &first : {Fail(Failure::CONNECT, Sent::NO), Fail(Failure::SEND, Sent::MAYBE), Fail(Failure::RECEIVE, Sent::YES), Answer(429),
	                    Answer(502), Answer(503), Answer(504)}) {
		World w({first, Answer(200)});
		CHECK(w.Run(With(Repeat::IDEMPOTENT)).attempts == 2);
	}

	World pooled({Answer(200), Answer(200), Fail(Failure::SEND, Sent::MAYBE), Answer(200)});
	pooled.canceller.stopped = [] { return false; };
	pooled.policy.max_retries = 0;
	pooled.Run();
	pooled.Run(With(Repeat::IDEMPOTENT, "PUT"));
	CHECK(pooled.site.sent[1].connection == 1);
	CHECK(pooled.site.sent[0].cancellable);
	CHECK_FALSE(pooled.site.sent[1].cancellable);
	auto o = pooled.Run(With(Repeat::IDEMPOTENT, "PUT")); // closed while idle
	CHECK(o.attempt.response.status == 200);
	CHECK(o.attempts == 1);
	CHECK(pooled.site.sent[3].connection == 2);

	int asked = 0;
	World stopped({Answer(503)});
	stopped.canceller.stopped = [&] { return ++asked > 3; };
	CHECK(stopped.Run(With(Repeat::IDEMPOTENT)).attempt.failure == Failure::CANCELLED); // in the pause
}

TEST_CASE("a refused token is replaced for a write that may be repeated, or if 401 is judged a refusal", "[http][exchange][idempotent][judge][login]") {
	auto refusal = [](const Attempt &a) { return a.response.status == 401 ? Judgement {Verdict::REFUSED, false} : JudgeByStatus(a); };
	struct Case {
		Repeat repeat;
		bool judged;
		int status;
	};
	for (auto &c : {Case {Repeat::IDEMPOTENT, false, 200}, Case {Repeat::NOT_PROCESSED_ONLY, false, 401},
	                Case {Repeat::NOT_PROCESSED_ONLY, true, 200}, Case {Repeat::NEVER, true, 401}}) {
		INFO(static_cast<int>(c.repeat) << " " << c.judged);
		Login login;
		World w({Answer(401), Answer(200)});
		w.login = &login;
		w.policy.judge = c.judged ? refusal : std::function<Judgement(const Attempt &)>();
		CHECK(w.Run(With(c.repeat)).attempt.response.status == c.status);
		CHECK(w.site.sent.size() == (c.status == 200 ? 2 : 1));
	}

	Login same;
	same.tokens = {"same"};
	World hopeless({Answer(401)});
	hopeless.login = &same;
	hopeless.policy.judge = refusal;
	hopeless.Run(With(Repeat::NOT_PROCESSED_ONLY));
	CHECK(hopeless.site.sent.size() == 1); // without a better login a repeat changes nothing
}

TEST_CASE("the caller says which 401 a better login could mend", "[http][exchange][login]") {
	Login login;
	World scope({Answer(401), Answer(200)});
	scope.login = &login;
	int asked = 0;
	scope.policy.renew = [&](const Attempt &answered) {
		asked++;
		CHECK(answered.response.status == 401);
		return false;
	};
	auto outcome = scope.Run(With(Repeat::IDEMPOTENT));
	CHECK(outcome.attempt.response.status == 401);
	CHECK(outcome.attempts == 1);
	CHECK(asked == 1);
	CHECK(scope.site.sent.size() == 1);
	CHECK(login.rejected.empty()); // the login keeps its token

	Login expired;
	World token({Answer(401), Answer(200)});
	token.login = &expired;
	token.policy.renew = [](const Attempt &) { return true; };
	CHECK(token.Run(With(Repeat::IDEMPOTENT)).attempt.response.status == 200);
	CHECK(expired.rejected == std::vector<std::string> {"old"});

	Login other;
	World broken({Answer(503), Answer(200)});
	broken.login = &other;
	broken.policy.renew = [](const Attempt &) -> bool { throw std::logic_error("asked about something else than a 401"); };
	CHECK(broken.Run(With(Repeat::IDEMPOTENT)).attempt.response.status == 200);

	Login write_login;
	World write({Answer(401), Answer(200)}); // what may not be sent twice is not asked about
	write.login = &write_login;
	write.policy.renew = [](const Attempt &) { return true; };
	CHECK(write.Run(With(Repeat::NOT_PROCESSED_ONLY)).attempt.response.status == 401);
	CHECK(write.site.sent.size() == 1);
}

TEST_CASE("Retry-After may be a lower limit only", "[http][exchange]") {
	World eager({Answer(503, {{"retry-after", "0"}})});
	eager.policy.max_retries = 4;
	eager.Run();
	CHECK(eager.clock.Slept() == 0);

	World patient({Answer(503, {{"retry-after", "0"}})});
	patient.policy.max_retries = 4;
	patient.policy.retry_after_only_lengthens = true;
	patient.Run();
	CHECK(patient.clock.Slept() == 500 + 1000 + 2000 + 4000);

	World longer({Answer(429, {{"retry-after", "7"}}), Answer(200)});
	longer.policy.retry_after_only_lengthens = true;
	longer.Run();
	CHECK(longer.clock.Slept() == 7000);

	World others({Answer(503, {{"retry-after", "0"}}), Answer(200)}); // the site's other requests wait as long
	others.policy.retry_after_only_lengthens = true;
	others.policy.max_retries = 0;
	others.Run();
	others.Run();
	CHECK(others.clock.Slept() == 500);
}

TEST_CASE("delays may be spread, so that many clients do not come back together", "[http][exchange]") {
	std::set<int64_t> seen;
	for (int i = 0; i < 100; i++) {
		World w({Answer(502), Answer(200)});
		w.policy.jitter = 0.25;
		w.Run();
		CHECK(w.clock.Slept() >= 375);
		CHECK(w.clock.Slept() <= 625);
		seen.insert(w.clock.Slept());
	}
	CHECK(seen.size() > 10);

	World asked({Answer(429, {{"retry-after", "7"}}), Answer(200)}); // a time the site names is kept
	asked.policy.jitter = 0.25;
	asked.Run();
	CHECK(asked.clock.Slept() == 7000);
}
