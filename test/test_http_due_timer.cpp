#include "datazoo/http/due_timer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <future>

using namespace datazoo::http;
using std::chrono::milliseconds;

namespace {
TimePoint In(int ms) {
	return std::chrono::steady_clock::now() + milliseconds(ms);
}
int64_t Since(TimePoint t) {
	return std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - t).count();
}
} // namespace

TEST_CASE("the timer calls back when it is time, earliest first", "[http][timer]") {
	DueTimer timer(nullptr);
	std::promise<void> done;
	std::vector<int> order; // written by the timer's thread only
	const auto start = In(0);
	REQUIRE(timer.At(In(60), [&] {
		order.push_back(2);
		done.set_value();
	}));
	REQUIRE(timer.At(In(30), [&] { order.push_back(1); }));
	done.get_future().wait();
	CHECK(order == std::vector<int> {1, 2});
	CHECK(Since(start) >= 60);
}

TEST_CASE("a cancelled query does not wait for its pauses", "[http][timer]") {
	std::atomic<bool> stopped {false};
	DueTimer timer([&] { return stopped.load(); });
	std::promise<void> called;
	timer.At(In(60000), [&] { called.set_value(); });
	const auto start = In(0);
	stopped = true;
	called.get_future().wait();
	CHECK(Since(start) < 2000);
}

TEST_CASE("a stopped timer forgets what is left and takes nothing new", "[http][timer]") {
	DueTimer timer(nullptr);
	bool called = false;
	auto alive = std::make_shared<int>(1);
	timer.At(In(60000), [&called, alive] { called = true; });
	timer.Stop();
	CHECK_FALSE(called);
	CHECK(alive.use_count() == 1);
	CHECK_FALSE(timer.At(In(0), [&] { called = true; }));
	CHECK_FALSE(called);
}

TEST_CASE("a callback may set the next one", "[http][timer]") {
	DueTimer timer(nullptr);
	std::promise<void> done;
	timer.At(In(1), [&] { timer.At(In(1), [&] { done.set_value(); }); });
	done.get_future().wait();
}

TEST_CASE("a timer that is never needed starts no thread", "[http][timer]") {
	DueTimer timer(nullptr);
	CHECK_FALSE(timer.Running());
	timer.At(In(0), [] {});
	CHECK(timer.Running());
}
