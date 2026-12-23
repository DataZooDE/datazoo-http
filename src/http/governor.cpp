#include "datazoo/http/governor.hpp"

#include <algorithm>

namespace datazoo {
namespace http {

namespace {
constexpr uint32_t kSuccessesPerStream = 50;
constexpr int64_t kFirstPause = 500;
constexpr int64_t kLongestPause = 30000;
constexpr int64_t kGrowMs = 60000; // a window grows by one this often, also without requests: a throttle gets old
constexpr int64_t kRecheck = 20; // all permits are out: one comes back any moment
} // namespace

void Governor::AddScan(uint32_t max_streams) {
	scans.insert(std::max<uint32_t>(1, max_streams));
}

void Governor::RemoveScan(uint32_t max_streams) {
	auto it = scans.find(std::max<uint32_t>(1, max_streams));
	if (it != scans.end()) {
		scans.erase(it);
	}
}

uint32_t Governor::Limit() const {
	const uint32_t ceiling = scans.empty() ? 1 : *scans.rbegin();
	return window == 0 ? ceiling : std::min(window, ceiling);
}

bool Governor::TryAcquire(int64_t now, Permit &permit, int64_t &wait_ms, bool brief) {
	if (now < not_before) {
		wait_ms = not_before - now;
		return false;
	}
	while (window != 0 && now - changed_at >= kGrowMs) {
		Grow(changed_at + kGrowMs);
	}
	if (in_flight >= Limit() && !(brief && !throttled)) {
		wait_ms = kRecheck;
		return false;
	}
	in_flight++;
	permit.epoch = epoch;
	return true;
}

void Governor::Grow(int64_t now) {
	window++;
	successes = 0;
	changed_at = now;
	if (window >= (scans.empty() ? 2 : std::max<uint32_t>(2, *scans.rbegin()))) {
		window = 0; // back to what the scans ask for
		throttled = false;
	}
}

void Governor::Slow(const Permit &permit, int64_t now) {
	if (permit.epoch != epoch || Limit() < 2) {
		return;
	}
	window = Limit() / 2;
	changed_at = now;
	epoch++;
	successes = 0;
}

void Governor::Release(const Permit &permit, Outcome outcome, int64_t now, int64_t retry_after_ms) {
	const auto sent = in_flight;
	in_flight--;
	if (outcome == Outcome::THROTTLED) {
		if (permit.epoch == epoch) {
			window = std::max<uint32_t>(1, std::min(Limit(), sent) / 2);
			epoch++;
			successes = 0;
			throttles++;
			throttled = true;
			changed_at = now;
		}
		// also an answer from before the cut may name a longer pause; it never shortens one
		int64_t pause = retry_after_ms;
		if (pause < 0) {
			pause = kFirstPause;
			for (uint32_t i = 1; i < throttles && pause < kLongestPause; i++) {
				pause *= 2;
			}
			pause = std::min(pause, kLongestPause);
		}
		not_before = std::max(not_before, now + pause);
		return;
	}
	if (outcome != Outcome::SUCCESS || permit.epoch != epoch) {
		return;
	}
	throttles = 0;
	if (window != 0 && ++successes >= kSuccessesPerStream) {
		Grow(now);
	}
}

} // namespace http
} // namespace datazoo
