#include "datazoo/http/due_timer.hpp"

#include <algorithm>
#include <vector>

namespace datazoo {
namespace http {

namespace {
constexpr std::chrono::milliseconds kAsk {10}; // how often a wait asks whether to stop
}

bool DueTimer::At(TimePoint due, std::function<void()> callback) {
	{
		std::lock_guard<std::mutex> guard(lock);
		if (ended) {
			return false;
		}
		if (!thread.joinable()) {
			thread = std::thread([this] { Run(); });
		}
		waiting.emplace(due, std::move(callback));
	}
	changed.notify_one();
	return true;
}

void DueTimer::Stop() {
	{
		std::lock_guard<std::mutex> guard(lock);
		ended = true;
	}
	changed.notify_one();
	if (thread.joinable()) {
		thread.join();
	}
	waiting.clear();
}

bool DueTimer::Running() {
	std::lock_guard<std::mutex> guard(lock);
	return thread.joinable();
}

void DueTimer::Run() {
	std::unique_lock<std::mutex> guard(lock);
	while (!ended) {
		if (waiting.empty()) {
			changed.wait(guard);
			continue;
		}
		const bool all = stopped && stopped();
		const auto now = std::chrono::steady_clock::now();
		std::vector<std::function<void()>> due;
		while (!waiting.empty() && (all || waiting.begin()->first <= now)) {
			due.push_back(std::move(waiting.begin()->second));
			waiting.erase(waiting.begin());
		}
		if (due.empty()) {
			const auto next = waiting.begin()->first;
			changed.wait_until(guard, stopped ? std::min(next, now + kAsk) : next);
			continue;
		}
		guard.unlock();
		for (auto &callback : due) {
			callback();
		}
		due.clear(); // what the callbacks hold goes before the lock is taken
		guard.lock();
	}
}

} // namespace http
} // namespace datazoo
