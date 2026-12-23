#include "datazoo/oauth2/token_store.hpp"
#include "http_script.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <thread>

#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace datazoo::oauth2;
using script::FakeClock;
using std::chrono::milliseconds;
using std::chrono::seconds;
using Canceller_ = datazoo::http::Canceller;

namespace {
TokenAnswer Tokens(const std::string &access, int64_t expires_in = 3600, const std::string &refresh = "") {
	TokenAnswer t;
	t.access_token = access;
	t.refresh_token = refresh;
	t.expires_in = expires_in;
	return t;
}

//! "t1", "t2", ... unless `behave` does something else.
struct Counting : Grant {
	std::atomic<int> fetched {0};
	int64_t expires_in = 3600;
	std::function<void(int number)> behave;
	std::function<void()> while_keeping;
	std::vector<std::string> refresh_tokens, rotated;
	Result Fetch(const std::string &refresh_token, const Canceller_ &) override {
		const int n = ++fetched;
		refresh_tokens.push_back(refresh_token);
		if (behave) {
			behave(n);
		}
		Result r;
		r.tokens = Tokens("t" + std::to_string(n), expires_in, refresh_token.empty() ? "" : "r" + std::to_string(n));
		r.rotated = !refresh_token.empty();
		return r;
	}
	void Rotated(const std::string &refresh_token) override {
		if (while_keeping) {
			while_keeping();
		}
		rotated.push_back(refresh_token);
	}
};
const datazoo::http::Canceller kGoOn;

void WaitUntil(const std::function<bool()> &done) {
	while (!done()) {
		std::this_thread::sleep_for(milliseconds(1));
	}
}
} // namespace

TEST_CASE("a token is fetched once and renewed a minute before it ends", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t1");
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t1");
	clock.now += seconds(3539);
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t1");
	clock.now += seconds(1);
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t2");
	CHECK(store.AccessToken("b", "", kGoOn, grant) == "t3"); // another login

	grant.expires_in = 60; // a short one is used for half of its life, not never
	CHECK(store.AccessToken("c", "", kGoOn, grant) == "t4");
	clock.now += seconds(29);
	CHECK(store.AccessToken("c", "", kGoOn, grant) == "t4");
	clock.now += seconds(1);
	CHECK(store.AccessToken("c", "", kGoOn, grant) == "t5");

	grant.expires_in = 0; // unknown
	CHECK(store.AccessToken("d", "", kGoOn, grant) == "t6");
	clock.now += std::chrono::hours(1000);
	CHECK(store.AccessToken("d", "", kGoOn, grant) == "t6");
}

TEST_CASE("a token also ends while the computer sleeps", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	store.AccessToken("a", "", kGoOn, grant);
	clock.unix_seconds += 8 * 3600; // the steady clock stood still
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t2");
}

TEST_CASE("a refused token is replaced, by one that is already there if possible", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	store.AccessToken("a", "", kGoOn, grant);
	CHECK(store.AccessToken("a", "t1", kGoOn, grant) == "t2");
	CHECK(store.AccessToken("a", "t1", kGoOn, grant) == "t2"); // a slower thread with the old one
	CHECK(grant.fetched == 2);
}

TEST_CASE("the newest refresh token goes into the next fetch and out to the product", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	store.Seed("a", Tokens("t0", 3600, "r0"));
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t0");
	CHECK(store.AccessToken("a", "t0", kGoOn, grant) == "t1");
	CHECK(store.AccessToken("a", "t1", kGoOn, grant) == "t2");
	CHECK(grant.refresh_tokens == std::vector<std::string> {"r0", "r1"});
	CHECK(grant.rotated == std::vector<std::string> {"r1", "r2"});
	store.Forget("a");
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t3");
	CHECK(grant.refresh_tokens.back().empty());

	store.Seed("a", Tokens("t9", 3600, "r9"));
	store.Seed("a", Tokens("t10")); // a login without a refresh token does not inherit the last one's
	store.AccessToken("a", "t10", kGoOn, grant);
	CHECK(grant.refresh_tokens.back().empty());
}

TEST_CASE("many threads, one fetch", "[oauth2][store][threads]") {
	TokenStore store;
	Counting grant;
	std::atomic<int> now {0}, together {0};
	grant.behave = [&](int) {
		together += now++ > 0;
		std::this_thread::sleep_for(milliseconds(30));
		now--;
	};
	std::vector<std::thread> threads;
	std::vector<std::string> got(16);
	for (size_t i = 0; i < got.size(); i++) {
		threads.emplace_back([&, i] {
			for (int k = 0; k < 20; k++) {
				got[i] = store.AccessToken("a", got[i], kGoOn, grant); // each asks for a better one than it has
			}
		});
	}
	for (auto &t : threads) {
		t.join();
	}
	CHECK(together == 0);
	CHECK(grant.fetched <= 80); // about 20; more if a thread sleeps through somebody else's fetch. Not 16 * 20
	CHECK(grant.fetched >= 20);
}

TEST_CASE("who waits can be cancelled and has a deadline", "[oauth2][store][threads]") {
	TokenStore store;
	Counting grant, unused;
	std::atomic<bool> release {false};
	grant.behave = [&](int) { WaitUntil([&] { return release.load(); }); };
	std::thread fetching([&] { store.AccessToken("a", "", kGoOn, grant); });
	WaitUntil([&] { return grant.fetched == 1; });

	const auto start = std::chrono::steady_clock::now();
	Canceller_ stopped;
	stopped.stopped = [] { return true; };
	Canceller_ late;
	late.deadline = start + milliseconds(30);
	for (auto &c : {std::make_pair(stopped, LoginProblem::CANCELLED), std::make_pair(late, LoginProblem::DEADLINE)}) {
		try {
			store.AccessToken("a", "", c.first, unused);
			FAIL("no exception");
		} catch (LoginError &e) {
			CHECK(e.problem == c.second);
		}
	}
	CHECK(std::chrono::steady_clock::now() - start < seconds(5));
	CHECK(store.AccessToken("b", "", kGoOn, unused) == "t1"); // another login does not wait
	release = true;
	fetching.join();
	CHECK(unused.fetched == 1);
}

TEST_CASE("a failure is shared by those who waited for it, not by later calls", "[oauth2][store][threads]") {
	TokenStore store;
	Counting grant;
	std::atomic<int> waiting {0}, failed {0};
	grant.behave = [&](int n) {
		if (n == 1) {
			WaitUntil([&] { return waiting == 8; });
			std::this_thread::sleep_for(milliseconds(50));
			throw LoginError(LoginProblem::REFUSED, "no");
		}
	};
	std::vector<std::thread> threads;
	for (int i = 0; i < 9; i++) {
		threads.emplace_back([&] {
			Canceller_ c;
			bool first = true;
			c.stopped = [&] { // asked by a waiter only
				waiting += first;
				first = false;
				return false;
			};
			try {
				store.AccessToken("a", "", c, grant);
			} catch (LoginError &e) {
				failed += e.problem == LoginProblem::REFUSED && e.what() == std::string("no");
			}
		});
	}
	for (auto &t : threads) {
		t.join();
	}
	CHECK(failed == 9);
	CHECK(grant.fetched == 1);
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t2");
}

TEST_CASE("a failed login can be remembered for a while", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	Reuse reuse;
	reuse.failure = seconds(30);
	grant.behave = [](int n) {
		if (n <= 2) {
			throw LoginError(LoginProblem::REFUSED, "no " + std::to_string(n), OAuthError(), 400 + n);
		}
	};
	auto failure = [&](const std::string &identity) {
		try {
			return store.AccessToken(identity, "", kGoOn, grant, reuse);
		} catch (LoginError &e) {
			CHECK(e.problem == LoginProblem::REFUSED);
			CHECK("no " + std::to_string(e.status - 400) == e.what());
			return std::string(e.what());
		}
	};
	CHECK(failure("a") == "no 1");
	clock.now += seconds(29);
	CHECK(failure("a") == "no 1");
	CHECK(grant.fetched == 1);
	CHECK(failure("b") == "no 2"); // each login for itself
	clock.now += seconds(1);
	CHECK(failure("a") == "t3");
	clock.now += seconds(3600);
	CHECK(failure("a") == "t4"); // an old failure does not come back
}

TEST_CASE("a cancelled login is not remembered", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	Reuse reuse;
	reuse.failure = seconds(30);
	grant.behave = [](int n) {
		if (n == 1) {
			throw LoginError(LoginProblem::CANCELLED, "cancelled");
		}
	};
	CHECK_THROWS_AS(store.AccessToken("a", "", kGoOn, grant, reuse), LoginError);
	CHECK(store.AccessToken("a", "", kGoOn, grant, reuse) == "t2");
}

TEST_CASE("a new login ends the memory of the failed one", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	Reuse reuse;
	reuse.failure = seconds(30);
	grant.behave = [](int) { throw LoginError(LoginProblem::NEEDS_LOGIN, "no"); };
	CHECK_THROWS_AS(store.AccessToken("a", "", kGoOn, grant, reuse), LoginError);
	store.Seed("a", Tokens("seeded", 0));
	CHECK(store.AccessToken("a", "", kGoOn, grant, reuse) == "seeded");
	CHECK_THROWS_AS(store.AccessToken("a", "seeded", kGoOn, grant, reuse), LoginError);
	CHECK(grant.fetched == 2);
}

TEST_CASE("a caller can ask for a token that is not older than it likes", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	Reuse young;
	young.age = seconds(10);
	CHECK(store.AccessToken("a", "", kGoOn, grant, young) == "t1");
	clock.now += seconds(9);
	CHECK(store.AccessToken("a", "", kGoOn, grant, young) == "t1");
	clock.now += seconds(1);
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "t1");
	CHECK(store.AccessToken("a", "", kGoOn, grant, young) == "t2");
}

TEST_CASE("if the fetching query is stopped, a waiting one takes over", "[oauth2][store][threads]") {
	for (int kind = 0; kind < 2; kind++) {
		TokenStore store;
		Counting grant;
		std::atomic<bool> waiting {false};
		grant.behave = [&](int n) {
			if (n == 1) {
				WaitUntil([&] { return waiting.load(); });
				if (kind == 0) {
					throw LoginError(LoginProblem::CANCELLED, "cancelled");
				}
				throw std::bad_alloc();
			}
		};
		std::thread fetching([&] { CHECK_THROWS(store.AccessToken("a", "", kGoOn, grant)); });
		WaitUntil([&] { return grant.fetched == 1; });
		Canceller_ c;
		c.stopped = [&] {
			waiting = true;
			return false;
		};
		CHECK(store.AccessToken("a", "", c, grant) == "t2");
		fetching.join();
	}
}

TEST_CASE("a login during a refresh wins", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(256, clock);
	Counting grant;
	store.Seed("a", Tokens("old", 1, "r-old"));
	clock.now += seconds(1);
	SECTION("over its result") {
		grant.behave = [&](int) { store.Seed("a", Tokens("new", 3600, "r-new")); };
	}
	SECTION("over its failure") {
		grant.behave = [&](int) {
			store.Seed("a", Tokens("new", 3600, "r-new"));
			throw LoginError(LoginProblem::NEEDS_LOGIN, "old login");
		};
	}
	CHECK(store.AccessToken("a", "", kGoOn, grant) == "new");
	CHECK(grant.rotated.empty()); // the old login's token must not be written over the new one
	grant.behave = nullptr;
	store.AccessToken("a", "new", kGoOn, grant);
	CHECK(grant.refresh_tokens.back() == "r-new");
}

TEST_CASE("new refresh tokens are kept in their order", "[oauth2][store][threads]") {
	TokenStore store;
	Counting grant;
	store.Seed("a", Tokens("t0", 3600, "r0"));
	std::thread next;
	std::atomic<bool> first {true};
	grant.while_keeping = [&] { // the first one is slow to write it down ...
		if (!first.exchange(false)) {
			return;
		}
		CHECK(store.AccessToken("a", "t0", kGoOn, grant) == "t1"); // others can use the new token already
		next = std::thread([&] { store.AccessToken("a", "t1", kGoOn, grant); });
		std::this_thread::sleep_for(milliseconds(50));
		CHECK(grant.fetched == 1); // ... and the next refresh waits
	};
	store.AccessToken("a", "t0", kGoOn, grant);
	next.join();
	CHECK(grant.rotated == std::vector<std::string> {"r1", "r2"});
}

TEST_CASE("the store is bounded; the login used longest ago goes first", "[oauth2][store]") {
	FakeClock clock;
	TokenStore store(3, clock);
	Counting grant;
	for (auto id : {"a", "b", "c"}) {
		store.AccessToken(id, "", kGoOn, grant);
		clock.now += seconds(1);
	}
	store.AccessToken("a", "", kGoOn, grant);
	clock.now += seconds(1);
	store.AccessToken("d", "", kGoOn, grant);
	CHECK(store.Logins() == 3);
	CHECK(grant.fetched == 4);
	store.AccessToken("a", "", kGoOn, grant);
	CHECK(grant.fetched == 4);
	store.AccessToken("b", "", kGoOn, grant);
	CHECK(grant.fetched == 5);

	// a login that is being fetched stays
	grant.behave = [&](int n) {
		if (n == 6) {
			clock.now += seconds(1);
			Counting others;
			for (auto id : {"v", "w", "x", "y"}) {
				store.AccessToken(id, "", kGoOn, others);
			}
		}
	};
	CHECK(store.AccessToken("e", "", kGoOn, grant) == "t6");
	CHECK(store.AccessToken("e", "", kGoOn, grant) == "t6");
	CHECK(store.Logins() <= 3);
}

TEST_CASE("a refresh token is spent once per login", "[oauth2][store]") {
	TokenStore store(1);
	CHECK(store.Spend("a", "r1"));
	CHECK_FALSE(store.Spend("a", "r1"));
	CHECK(store.Spent("a", "r1"));
	CHECK_FALSE(store.Spent("b", "r1"));
	CHECK(store.Spend("a", "r2"));
	store.Unspend("a", "r2");
	CHECK_FALSE(store.Spent("a", "r2"));
	store.Forget("a");
	store.Seed("b", Tokens("t"));
	store.Seed("c", Tokens("t")); // the login is gone, not what is known of its token
	CHECK(store.Spent("a", "r1"));
	for (int i = 0; i < 5000; i++) {
		store.Spend("z", std::to_string(i));
	}
	CHECK_FALSE(store.Spent("a", "r1")); // bounded all the same
	CHECK(store.Spent("z", "4999"));
}

TEST_CASE("after a fork the child has the tokens and does not wait for its parent's threads", "[oauth2][store][fork]") {
	FakeClock clock;
	std::atomic<int64_t> process {1};
	TokenStore store(256, clock, [&] { return process.load(); });
	Counting grant;
	store.AccessToken("a", "", kGoOn, grant);
	grant.behave = [&](int n) {
		if (n == 2) { // while the parent fetches for "b" ...
			process = 2;
			Counting childs;
			Canceller_ c;
			c.deadline = clock.now + seconds(10);
			CHECK(store.AccessToken("a", "", c, childs) == "t1");
			CHECK(childs.fetched == 0);
			CHECK(store.AccessToken("b", "", c, childs) == "t1");
			CHECK(childs.fetched == 1);
		}
	};
	store.AccessToken("b", "", kGoOn, grant);
}

#ifndef _WIN32
TEST_CASE("a real child process fetches for itself while its parent is fetching", "[oauth2][store][fork]") {
	TokenStore store;
	Counting grant;
	std::atomic<bool> release {false};
	grant.behave = [&](int) { WaitUntil([&] { return release.load(); }); };
	std::thread fetching([&] { store.AccessToken("a", "", kGoOn, grant); });
	WaitUntil([&] { return grant.fetched == 1; });
	const auto child = fork();
	if (child == 0) {
		Canceller_ c;
		c.deadline = std::chrono::steady_clock::now() + seconds(5);
		Counting own;
		int code = 1;
		try {
			code = store.AccessToken("a", "", c, own) == "t1" && own.fetched == 1 ? 0 : 2;
		} catch (...) {
		}
		_exit(code);
	}
	int status = -1;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(status == 0);
	release = true;
	fetching.join();
}
#endif
