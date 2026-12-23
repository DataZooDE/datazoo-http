#include <catch2/catch_test_macros.hpp>
#include "datazoo/http/governor.hpp"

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

TEST_CASE("50 successes add one stream, until the window is no limit any more", "[governor]") {
	Governor g;
	g.AddScan(4);
	auto held = Fill(g, 0);
	for (auto &p : held) {
		g.Release(p, Outcome::THROTTLED, 0, 0);
	}
	REQUIRE(g.Limit() == 2);
	auto succeed = [&](int n) {
		Governor::Permit p;
		int64_t wait;
		for (int i = 0; i < n; i++) {
			REQUIRE(g.TryAcquire(1, p, wait));
			g.Release(p, Outcome::SUCCESS, 1);
		}
	};
	succeed(49);
	CHECK(g.Limit() == 2);
	succeed(1);
	CHECK(g.Limit() == 3);
	succeed(50);
	CHECK(g.Limit() == 4);
	CHECK(g.Window() == 0); // recovered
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
