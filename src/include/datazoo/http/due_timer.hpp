#pragma once
// Calls back at a given time, so that a pause occupies no thread that could work.
#include "datazoo/http/transport.hpp"

#include <condition_variable>
#include <map>
#include <mutex>
#include <thread>

namespace datazoo {
namespace http {

//! Its thread starts with the first callback and ends with Stop(), so it lives at most as long as its owner.
class DueTimer {
public:
	//! `stopped`: asked every 10 ms while something waits; true calls everything back at once. Empty: never.
	explicit DueTimer(std::function<bool()> stopped) : stopped(std::move(stopped)) {
	}
	~DueTimer() {
		Stop();
	}
	//! `callback` runs on the timer's thread and must not throw or block. False after Stop(): it will not be called.
	bool At(TimePoint due, std::function<void()> callback);
	//! Forgets what is left and waits for a callback that is running. Not to be called from a callback.
	void Stop();
	bool Running();

private:
	void Run();

	std::function<bool()> stopped;
	std::mutex lock;
	std::condition_variable changed;
	std::multimap<TimePoint, std::function<void()>> waiting;
	bool ended = false;
	std::thread thread;
};

} // namespace http
} // namespace datazoo
