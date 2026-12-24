#include "common.hpp"

#include <future>

namespace {
TimePoint In(int ms) {
	return steady_clock::now() + milliseconds(ms);
}
//! A lookup that blocks until it is let go. Shared with the threads, which may outlive the test.
struct Gate {
	std::mutex lock;
	std::condition_variable changed;
	bool open = false;
	int started = 0;
	void Pass() {
		std::unique_lock<std::mutex> guard(lock);
		started++;
		changed.notify_all();
		changed.wait(guard, [&] { return open; });
	}
	void Open() {
		std::lock_guard<std::mutex> guard(lock);
		open = true;
		changed.notify_all();
	}
	int Started() {
		std::lock_guard<std::mutex> guard(lock);
		return started;
	}
	void WaitFor(int n) {
		std::unique_lock<std::mutex> guard(lock);
		changed.wait(guard, [&] { return started >= n; });
	}
};
} // namespace

TEST_CASE("a numeric host needs no lookup", "[http][resolver]") {
	Resolver r([](const std::string &) -> std::vector<std::string> { throw std::runtime_error("asked"); });
	CHECK(r.Resolve("127.0.0.1", {}, In(1000)).addresses == std::vector<std::string> {"127.0.0.1"});
	CHECK(r.Resolve("::1", {}, In(1000)).addresses == std::vector<std::string> {"::1"});
}

TEST_CASE("a lookup reports its addresses or why there are none", "[http][resolver]") {
	Resolver r([](const std::string &host) -> std::vector<std::string> {
		if (host == "none") {
			throw std::runtime_error("no such host");
		}
		if (host == "empty") {
			return {};
		}
		return {"::1", "127.0.0.1"};
	});
	CHECK(r.Resolve("a.example", {}, In(1000)).addresses == std::vector<std::string> {"::1", "127.0.0.1"});
	auto none = r.Resolve("none", {}, In(1000));
	CHECK(none.failure == Failure::RESOLVE);
	CHECK(none.error == "cannot find the host none: no such host");
	CHECK(r.Resolve("empty", {}, In(1000)).failure == Failure::RESOLVE);
}

TEST_CASE("the system's lookup knows localhost", "[http][resolver]") {
	auto a = Resolver::Shared().Resolve("localhost", {}, In(10000));
	INFO(a.error);
	REQUIRE(a.failure == Failure::NONE);
	for (auto &address : a.addresses) {
		CHECK((address == "127.0.0.1" || address == "::1"));
	}
}

TEST_CASE("a lookup that hangs can be left", "[http][resolver]") {
	auto gate = std::make_shared<Gate>();
	Resolver r([gate](const std::string &) {
		gate->Pass();
		return std::vector<std::string> {"127.0.0.1"};
	});
	SECTION("stopped") {
		StopAfter stop(100);
		CHECK(r.Resolve("slow", stop.canceller, In(10000)).failure == Failure::CANCELLED);
		CHECK(stop.Late() < kPromptly);
	}
	SECTION("deadline, without a stop flag") {
		const auto start = steady_clock::now();
		CHECK(r.Resolve("slow", Within(100), In(10000)).failure == Failure::DEADLINE);
		CHECK(Since(start) < 100 + kPromptly);
	}
	SECTION("connect time-out") {
		auto a = r.Resolve("slow", {}, In(100));
		CHECK(a.failure == Failure::RESOLVE);
		CHECK(a.timed_out);
		CHECK(a.error == "cannot find the host slow: no answer in time");
	}
	gate->Open();
}

TEST_CASE("lookups are bounded and shared", "[http][resolver]") {
	auto gate = std::make_shared<Gate>();
	Resolver r(
	    [gate](const std::string &) {
		    gate->Pass();
		    return std::vector<std::string> {"127.0.0.1"};
	    },
	    2);
	for (int i = 0; i < 5; i++) {
		CHECK(r.Resolve("a", {}, In(30)).failure == Failure::RESOLVE);
	}
	gate->WaitFor(1);
	CHECK(gate->Started() == 1); // the same host: one lookup
	CHECK(r.Resolve("b", {}, In(30)).failure == Failure::RESOLVE);
	gate->WaitFor(2);
	StopAfter stop(50);
	CHECK(r.Resolve("c", stop.canceller, In(10000)).failure == Failure::CANCELLED); // no thread left: waits, stoppable
	CHECK(gate->Started() == 2);

	auto waiting = std::async(std::launch::async, [&] { return r.Resolve("d", {}, In(10000)); });
	gate->Open();
	CHECK(waiting.get().addresses.size() == 1); // gets the thread the others gave back
}
