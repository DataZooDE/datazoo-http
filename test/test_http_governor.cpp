#include <catch2/catch_test_macros.hpp>
#include "datazoo/http/governor.hpp"

#include <map>
#include <random>
#include <vector>

using namespace datazoo::http;
using Outcome = Governor::Outcome;

namespace {
//! Takes as many permits as the governor gives at `now`.
std::vector<Governor::Permit> Fill(Governor &g, int64_t now) {
	std::vector<Governor::Permit> out;
	Governor::Permit p;
	int64_t wait;
	while (out.size() < 1000 && g.TryAcquire(now, p, wait)) {
		out.push_back(p);
	}
	return out;
}
} // namespace

TEST_CASE("without a throttle the largest active scan is the limit", "[governor]") {
	Governor g;
	CHECK(g.Limit() == 1);
	g.AddScan(1);
	CHECK(g.Limit() == 1);
	g.AddScan(8);
	CHECK(g.Limit() == 8); // no ramp-up because a smaller scan came first
	auto held = Fill(g, 0);
	CHECK(held.size() == 8);
	g.RemoveScan(8);
	CHECK(g.Limit() == 1);
	for (auto &p : held) {
		g.Release(p, Outcome::SUCCESS, 1);
	}
	CHECK(g.InFlight() == 0);
	CHECK(g.Window() == 0);
}

TEST_CASE("the smallest active scan is the limit, if that is what the numbers mean", "[governor]") {
	Governors all(0, Ceiling::SMALLEST);
	auto &g = all.Of({"https", "api.example.com", 443}, "login").governor;
	CHECK(g.Limit() == 1);
	g.AddScan(8);
	CHECK(g.Limit() == 8);
	auto held = Fill(g, 0);
	CHECK(held.size() == 8);
	g.AddScan(1);
	CHECK(g.Limit() == 1);
	for (int i = 0; i < 7; i++) { // those that are out may end, but no new one starts beside them
		g.Release(held[i], Outcome::SUCCESS, 1);
		CHECK(Fill(g, 1).empty());
	}
	g.Release(held[7], Outcome::SUCCESS, 1);
	auto one = Fill(g, 2);
	CHECK(one.size() == 1);
	g.Release(one[0], Outcome::SUCCESS, 3);
	g.RemoveScan(1);
	CHECK(g.Limit() == 8);
}

TEST_CASE("a small scan does not make the governor forget a throttle", "[governor]") {
	Governor g(Ceiling::SMALLEST);
	g.AddScan(8);
	for (auto &p : Fill(g, 0)) {
		g.Release(p, Outcome::THROTTLED, 10, 0);
	}
	REQUIRE(g.Limit() == 4);
	g.AddScan(1);
	Governor::Permit p;
	int64_t wait;
	REQUIRE(g.TryAcquire(20, p, wait));
	g.Release(p, Outcome::SUCCESS, 21);
	g.RemoveScan(1);
	CHECK(g.Limit() == 5); // one success, one stream more; not all of them
}

TEST_CASE("a throttle halves what was in flight, and one burst counts once", "[governor]") {
	Governor g;
	g.AddScan(8);
	auto held = Fill(g, 0);
	REQUIRE(held.size() == 8);
	for (auto &p : held) {
		g.Release(p, Outcome::THROTTLED, 10, 0);
	}
	CHECK(g.Limit() == 4);
	auto next = Fill(g, 20);
	REQUIRE(next.size() == 4);
	g.Release(next[0], Outcome::THROTTLED, 30, 0);
	CHECK(g.Limit() == 2);
	g.Release(next[1], Outcome::THROTTLED, 5000, 0); // sent before that cut, answered much later
	CHECK(g.Limit() == 2);
}

TEST_CASE("the cut starts from the requests in flight, not from an unused limit", "[governor]") {
	Governor g;
	g.AddScan(8);
	Governor::Permit a, b;
	int64_t wait;
	REQUIRE(g.TryAcquire(0, a, wait));
	REQUIRE(g.TryAcquire(0, b, wait));
	g.Release(a, Outcome::THROTTLED, 1, 0);
	CHECK(g.Limit() == 1);
}

TEST_CASE("the limit never reaches zero", "[governor]") {
	Governor g;
	g.AddScan(4);
	int64_t now = 0;
	for (int i = 0; i < 10; i++) {
		auto held = Fill(g, now);
		REQUIRE(held.size() >= 1);
		for (auto &p : held) {
			g.Release(p, Outcome::THROTTLED, now, 0);
		}
		CHECK(g.Limit() >= 1);
		now += 1;
	}
	CHECK(g.Limit() == 1);
}

TEST_CASE("Retry-After stops everyone, and a shorter one does not cut it short", "[governor]") {
	Governor g;
	g.AddScan(4);
	auto held = Fill(g, 0);
	g.Release(held[0], Outcome::THROTTLED, 100, 5000);
	g.Release(held[1], Outcome::THROTTLED, 200, 1000);
	g.Release(held[2], Outcome::SUCCESS, 210);
	g.Release(held[3], Outcome::SUCCESS, 220);
	Governor::Permit p;
	int64_t wait = 0;
	CHECK_FALSE(g.TryAcquire(300, p, wait));
	CHECK(wait == 4800);
	CHECK_FALSE(g.TryAcquire(5099, p, wait));
	CHECK(wait == 1);
	CHECK(g.TryAcquire(5100, p, wait));
}

TEST_CASE("without Retry-After the pause doubles with every throttle in a row", "[governor]") {
	Governor g;
	g.AddScan(1);
	Governor::Permit p;
	int64_t wait = 0, now = 0, previous = 0;
	for (int i = 0; i < 12; i++) {
		REQUIRE(g.TryAcquire(now, p, wait));
		g.Release(p, Outcome::THROTTLED, now);
		REQUIRE_FALSE(g.TryAcquire(now, p, wait));
		CHECK((wait == previous * 2 || previous == 0 || wait == 30000));
		CHECK(wait <= 30000);
		previous = wait;
		now += wait;
	}
	CHECK(previous == 30000);
	REQUIRE(g.TryAcquire(now, p, wait));
	g.Release(p, Outcome::SUCCESS, now);
	REQUIRE(g.TryAcquire(now, p, wait));
	g.Release(p, Outcome::THROTTLED, now);
	REQUIRE_FALSE(g.TryAcquire(now, p, wait));
	CHECK(wait == 500);
}

TEST_CASE("after a first throttle every success adds a stream, until the window is no limit any more", "[governor]") {
	Governor g;
	g.AddScan(4);
	auto held = Fill(g, 0);
	for (auto &p : held) {
		g.Release(p, Outcome::THROTTLED, 0, 0);
	}
	REQUIRE(g.Limit() == 2);
	auto next = Fill(g, 1);
	REQUIRE(next.size() == 2);
	g.Release(next[0], Outcome::SUCCESS, 1);
	CHECK(g.Limit() == 3);
	g.Release(next[1], Outcome::SUCCESS, 1);
	CHECK(g.Limit() == 4);
	CHECK(g.Window() == 0); // recovered
}

TEST_CASE("every further throttle makes the way back four times as long, and a calm minute undoes one", "[governor]") {
	Governor g;
	g.AddScan(100);
	int64_t now = 0;
	//! How many successes the next stream takes.
	auto next_stream = [&] {
		const auto before = g.Limit();
		int n = 0;
		while (g.Limit() == before && n < 5000) {
			Governor::Permit p;
			int64_t wait;
			REQUIRE(g.TryAcquire(now, p, wait));
			g.Release(p, Outcome::SUCCESS, now);
			n++;
		}
		return n;
	};
	auto throttle = [&] {
		Governor::Permit p;
		int64_t wait;
		REQUIRE(g.TryAcquire(now, p, wait));
		g.Release(p, Outcome::THROTTLED, now, 0);
	};
	for (int expected : {1, 4, 16, 64, 256, 1024, 1024}) {
		throttle();
		CHECK(next_stream() == expected);
	}
	auto calm = [&](int64_t time) {
		now += time;
		Governor::Permit p;
		int64_t wait;
		REQUIRE(g.TryAcquire(now, p, wait)); // also a stream for the time that went by
		g.Release(p, Outcome::OTHER, now);
	};
	calm(60000);
	CHECK(next_stream() == 256);
	calm(60000);
	CHECK(next_stream() == 64);
	calm(10 * 60000);
	CHECK(next_stream() == 1);
}

TEST_CASE("a throttle that finds one request in flight halves what was in flight just before", "[governor]") {
	Governor g;
	g.AddScan(16);
	auto held = Fill(g, 0);
	REQUIRE(held.size() == 16);
	for (size_t i = 1; i < held.size(); i++) {
		g.Release(held[i], Outcome::SUCCESS, 100);
	}
	SECTION("a moment later") {
		g.Release(held[0], Outcome::THROTTLED, 200, 0);
		CHECK(g.Limit() == 8);
	}
	SECTION("much later, when that says nothing any more") {
		Governor::Permit p;
		int64_t wait;
		for (int64_t now = 5000; now < 60000; now += 5000) {
			REQUIRE(g.TryAcquire(now, p, wait));
			g.Release(p, Outcome::SUCCESS, now);
		}
		g.Release(held[0], Outcome::THROTTLED, 60000, 0);
		CHECK(g.Limit() == 1);
	}
}

TEST_CASE("a pause is no time to recover in", "[governor]") {
	Governor g;
	g.AddScan(8);
	auto held = Fill(g, 0);
	for (auto &p : held) {
		g.Release(p, Outcome::THROTTLED, 0, 300000);
	}
	CHECK(Fill(g, 300000).size() == 4);
}

namespace {
//! A scan with work without end against a site that answers after 100 ms.
struct Load {
	Governor g;
	std::multimap<int64_t, std::pair<Governor::Permit, bool>> out; // when it is answered, and whether with a 429
	int64_t now = 0;
	int answers = 0, throttled = 0;

	//! `refuse(in_flight, now)`: decides when a request arrives.
	template <class F>
	void Run(int64_t until, F &&refuse) {
		for (; now < until; now += 10) {
			while (!out.empty() && out.begin()->first <= now) {
				auto a = out.begin()->second;
				out.erase(out.begin());
				(a.second ? throttled : answers)++;
				g.Release(a.first, a.second ? Outcome::THROTTLED : Outcome::SUCCESS, now, a.second ? 1000 : -1);
			}
			Governor::Permit p;
			int64_t wait;
			while (g.TryAcquire(now, p, wait)) {
				const bool no = refuse(g.InFlight(), now);
				out.emplace(now + (no ? 10 : 100), std::make_pair(p, no));
			}
		}
	}
};
} // namespace

TEST_CASE("one throttle costs a scan about its pause", "[governor][time]") {
	Load load;
	load.g.AddScan(16);
	bool once = false;
	// The first request is refused while it is alone: nothing is known about how many are fine.
	load.Run(3000, [&](uint32_t in_flight, int64_t) { return in_flight == 1 && !once && (once = true); });
	INFO(load.answers);
	CHECK(load.throttled == 1);
	CHECK(load.answers >= 200); // 480 without the throttle, and 160 of these fall into its pause
}

TEST_CASE("a site that allows fewer requests than a scan wants is not asked too much again and again", "[governor][time]") {
	SECTION("so many at once") {
		Load load;
		load.g.AddScan(16);
		auto more_than_eight = [](uint32_t in_flight, int64_t) { return in_flight > 8; };
		load.Run(600000, more_than_eight);
		const auto answers = load.answers, throttled = load.throttled;
		load.Run(1200000, more_than_eight);
		INFO(answers << " then " << load.answers - answers << ", throttled " << throttled << " then " << load.throttled - throttled);
		CHECK(load.throttled - throttled <= 30); // in ten minutes
		CHECK(load.answers - answers >= 24000);  // of 48000 at best
	}
	SECTION("so many in a time") {
		Load load;
		load.g.AddScan(16);
		int64_t second = -1;
		int in_second = 0;
		auto fifty_a_second = [&](uint32_t, int64_t now) {
			if (now / 1000 != second) {
				second = now / 1000;
				in_second = 0;
			}
			return ++in_second > 50;
		};
		load.Run(600000, fifty_a_second);
		const auto answers = load.answers, throttled = load.throttled;
		load.Run(1200000, fifty_a_second);
		INFO(answers << " then " << load.answers - answers << ", throttled " << throttled << " then " << load.throttled - throttled);
		CHECK(load.throttled - throttled <= 60);
		CHECK(load.answers - answers >= 15000); // of 30000 at best
	}
}

TEST_CASE("successes sent before a cut do not count, and a throttle starts the count again", "[governor]") {
	Governor g;
	g.AddScan(100);
	auto held = Fill(g, 0);
	REQUIRE(held.size() == 100);
	g.Release(held[0], Outcome::THROTTLED, 0, 0);
	CHECK(g.Limit() == 50);
	for (size_t i = 1; i < held.size(); i++) {
		g.Release(held[i], Outcome::SUCCESS, 1);
	}
	CHECK(g.Limit() == 50);
}

TEST_CASE("an error that is no throttle only gives the permit back", "[governor]") {
	Governor g;
	g.AddScan(2);
	auto held = Fill(g, 0);
	g.Release(held[0], Outcome::OTHER, 0);
	CHECK(g.InFlight() == 1);
	CHECK(g.Limit() == 2);
}

TEST_CASE("property: permits never exceed the limit that held when they were given", "[governor][property]") {
	std::mt19937 rng(20261204);
	Governor g;
	std::vector<Governor::Permit> held;
	std::vector<uint32_t> scans;
	int64_t now = 0;
	for (int i = 0; i < 100000; i++) {
		now += rng() % 20;
		switch (rng() % 8) {
		case 0:
			if (scans.size() < 5) {
				scans.push_back(1 + rng() % 8);
				g.AddScan(scans.back());
			}
			break;
		case 1:
			if (!scans.empty()) {
				g.RemoveScan(scans.back());
				scans.pop_back();
			}
			break;
		case 2:
		case 3:
		case 4: {
			Governor::Permit p;
			int64_t wait = 0;
			const auto before = g.InFlight();
			if (g.TryAcquire(now, p, wait)) {
				REQUIRE(before < g.Limit());
				held.push_back(p);
			} else {
				REQUIRE(wait > 0);
			}
			break;
		}
		default:
			if (!held.empty()) {
				auto r = rng() % 20;
				g.Release(held.back(), r == 0 ? Outcome::THROTTLED : r == 1 ? Outcome::OTHER : Outcome::SUCCESS, now,
				          r == 0 && rng() % 2 ? static_cast<int64_t>(rng() % 300) : -1);
				held.pop_back();
			}
		}
		REQUIRE(g.InFlight() == held.size());
		REQUIRE(g.Limit() >= 1);
	}
}

TEST_CASE("metadata does not wait for a scan's streams, but for a throttled instance", "[governor]") {
	Governor g;
	g.AddScan(2);
	auto held = Fill(g, 0);
	REQUIRE(held.size() == 2);
	Governor::Permit p;
	int64_t wait;
	CHECK_FALSE(g.TryAcquire(0, p, wait));
	REQUIRE(g.TryAcquire(0, p, wait, true));
	g.Release(p, Outcome::SUCCESS, 1);
	CHECK(g.InFlight() == 2);
	g.Release(held[0], Outcome::THROTTLED, 1, 1000);
	CHECK_FALSE(g.TryAcquire(500, p, wait, true));
	CHECK(wait == 501);
	CHECK_FALSE(g.TryAcquire(2000, p, wait, true)); // one at a time now, and one is out
	g.Release(held[1], Outcome::SUCCESS, 2000);
	CHECK(g.TryAcquire(2000, p, wait, true));
}

TEST_CASE("slow answers halve the streams without a pause, once per burst", "[governor]") {
	Governor g;
	g.AddScan(8);
	auto held = Fill(g, 0);
	for (auto &p : held) {
		g.Release(p, Outcome::SUCCESS, 100);
	}
	g.Slow(held[0], 0);
	CHECK(g.Limit() == 4);
	g.Slow(held[1], 0); // sent before that cut
	CHECK(g.Limit() == 4);
	auto next = Fill(g, 100); // no pause
	REQUIRE(next.size() == 4);
	for (int i = 0; i < 10; i++) {
		Governor::Permit p = next[0];
		g.Slow(p, 0);
	}
	CHECK(g.Limit() == 2);
	for (auto &p : next) {
		g.Release(p, Outcome::SUCCESS, 200);
	}
	for (int i = 0; i < 1000; i++) { // and it recovers
		Governor::Permit p;
		int64_t wait;
		REQUIRE(g.TryAcquire(300 + i, p, wait));
		g.Release(p, Outcome::SUCCESS, 300 + i);
	}
	CHECK(g.Limit() == 8);
}

TEST_CASE("a throttled instance recovers without a scan, too", "[governor]") {
	for (bool scan_first : {true, false}) {
		Governor g;
		if (scan_first) {
			g.AddScan(2);
		}
		Governor::Permit p, q;
		int64_t wait;
		REQUIRE(g.TryAcquire(0, p, wait, true));
		g.Release(p, Outcome::THROTTLED, 0, 0);
		if (scan_first) {
			g.RemoveScan(2);
		}
		REQUIRE(g.TryAcquire(1, p, wait, true));
		CHECK_FALSE(g.TryAcquire(1, q, wait, true)); // one at a time for now
		g.Release(p, Outcome::SUCCESS, 1);
		for (int i = 0; i < 100; i++) {
			REQUIRE(g.TryAcquire(2 + i, p, wait, true));
			g.Release(p, Outcome::SUCCESS, 2 + i);
		}
		REQUIRE(g.TryAcquire(200, p, wait, true));
		CHECK(g.TryAcquire(200, q, wait, true));
	}
}

TEST_CASE("one hanging request does not block the others for good after a throttle", "[governor]") {
	Governor g;
	Governor::Permit p, hanging;
	int64_t wait;
	REQUIRE(g.TryAcquire(0, p, wait, true));
	g.Release(p, Outcome::THROTTLED, 0, 0);
	REQUIRE(g.TryAcquire(1, hanging, wait, true));
	CHECK_FALSE(g.TryAcquire(30000, p, wait, true));
	CHECK(g.TryAcquire(61000, p, wait, true));
}

TEST_CASE("metadata does not wait for scans after slow answers", "[governor]") {
	Governor g;
	g.AddScan(2);
	auto held = Fill(g, 0);
	REQUIRE(held.size() == 2);
	g.Slow(held[0], 0);
	REQUIRE(g.Limit() == 1);
	Governor::Permit p;
	int64_t wait;
	CHECK_FALSE(g.TryAcquire(0, p, wait));
	CHECK(g.TryAcquire(0, p, wait, true));
}

TEST_CASE("last night's throttle does not slow down tonight's load", "[governor]") {
	constexpr int64_t kHour = 3600000;
	Governor g;
	g.AddScan(4);
	auto held = Fill(g, 0);
	for (auto &p : held) {
		g.Release(p, Outcome::THROTTLED, 0, 0);
	}
	REQUIRE(g.Limit() == 2);
	g.RemoveScan(4);
	g.AddScan(4); // registered before its first request
	CHECK(Fill(g, kHour).size() == 4);
}

TEST_CASE("a throttled scan gets its streams back by time as well, one a minute", "[governor]") {
	Governor g;
	g.AddScan(4);
	for (auto &p : Fill(g, 0)) {
		g.Release(p, Outcome::THROTTLED, 0, 0);
	}
	auto held = Fill(g, 59000);
	REQUIRE(held.size() == 2);
	auto more = Fill(g, 61000);
	CHECK(more.size() == 1);
	CHECK(Fill(g, 62000).empty());
	CHECK(Fill(g, 121000).size() == 1);
}

TEST_CASE("a pause does not remember the queries of long ago", "[governor]") {
	Governor g;
	Governor::Permit p;
	int64_t now = 0, wait = 0;
	const auto refused = [&] { // asks at `now`; the pause that follows
		REQUIRE(g.TryAcquire(now, p, wait));
		g.Release(p, Outcome::THROTTLED, now);
		REQUIRE_FALSE(g.TryAcquire(now, p, wait));
		return wait;
	};
	std::vector<int64_t> pauses;
	for (int i = 0; i < 5; i++) {
		pauses.push_back(refused());
		now += pauses.back();
	}
	CHECK(pauses == std::vector<int64_t> {500, 1000, 2000, 4000, 8000});
	now += 9999; // somebody still tries
	CHECK(refused() == 16000);
	now += 16000 + 10000;
	CHECK(refused() == 500);

	SECTION("but not while a request is on its way") {
		now += 500;
		CHECK(refused() == 1000);
		now += 1000;
		Governor::Permit slow;
		g.AddScan(4);
		REQUIRE(g.TryAcquire(now, slow, wait));
		now += 15000;
		g.Release(slow, Outcome::THROTTLED, now);
		REQUIRE_FALSE(g.TryAcquire(now, p, wait));
		CHECK(wait == 2000);
	}
}

TEST_CASE("each login on a site has a governor of its own", "[governor]") {
	Governors governors(8);
	const auto site = ParseUrl("https://site.example/a").origin;
	auto &one = governors.Of(site, "login one");
	CHECK(&governors.Of(ParseUrl("https://site.example/b").origin, "login one") == &one);
	CHECK(one.governor.Limit() == 8); // announced by the first caller already
	auto &two = governors.Of(site, "login two");
	CHECK(&governors.Of(ParseUrl("https://other.example/").origin, "login one") != &one);

	Governor::Permit permit;
	int64_t wait = 0;
	REQUIRE(one.governor.TryAcquire(0, permit, wait));
	one.governor.Release(permit, Outcome::THROTTLED, 0, 15000);
	CHECK_FALSE(one.governor.TryAcquire(1, permit, wait));
	CHECK(two.governor.TryAcquire(1, permit, wait)); // its quota is another one
}

TEST_CASE("a login's name cannot be taken for part of a site", "[governor]") {
	Governors governors;
	Origin site {"https", "a", 443}, with_port {"https", "a", 1};
	CHECK(&governors.Of(site, ":1") != &governors.Of(with_port, ""));
	CHECK(governors.Of(site, "").governor.Limit() == 1);
}
