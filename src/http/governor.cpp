#include "datazoo/http/governor.hpp"

#include <algorithm>

namespace datazoo {
namespace http {

namespace {
constexpr uint32_t kMostCuts = 6;      // 4^5 successes for one stream more
constexpr uint32_t kCutsWhenSlow = 4;  // slow answers show a site at its limit, so that is no place to hurry back to
constexpr int64_t kCalmMs = 60000;     // undoes one cut
constexpr int64_t kSpanMs = 10000;     // the peak of requests in flight is that of one or two of these
constexpr int64_t kFirstPause = 500;
constexpr int64_t kLongestPause = 30000;
constexpr int64_t kNobodyAsks = 10000; // so long after a pause: the next throttle has nothing to do with it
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
	const uint32_t most = scans.empty() ? 1 : ceiling == Ceiling::SMALLEST ? *scans.begin() : *scans.rbegin();
	return window == 0 ? most : std::min(window, most);
}

bool Governor::TryAcquire(int64_t now, Permit &permit, int64_t &wait_ms, bool brief) {
	if (now < not_before) {
		wait_ms = not_before - now;
		return false;
	}
	if (throttles > 0 && in_flight == 0 && now - kNobodyAsks >= std::max(not_before, released_at)) {
		throttles = 0;
	}
	Age(now);
	while (window != 0 && now - changed_at >= kGrowMs) {
		Grow(changed_at + kGrowMs);
	}
	if (in_flight >= Limit() && !(brief && !throttled)) {
		wait_ms = kRecheck;
		return false;
	}
	in_flight++;
	peak = std::max(peak, in_flight);
	permit.epoch = epoch;
	return true;
}

void Governor::Age(int64_t now) {
	while (cuts > 0 && now - calm_since >= kCalmMs) {
		cuts--;
		calm_since += kCalmMs;
	}
	if (now - span_start >= kSpanMs) {
		previous_peak = now - span_start < 2 * kSpanMs ? peak : 0;
		peak = in_flight;
		span_start = now;
	}
}

uint32_t Governor::SuccessesPerStream() const {
	return cuts < 2 ? 1 : 1u << (2 * (cuts - 1));
}

void Governor::CutTo(uint32_t streams, int64_t now) {
	window = std::max<uint32_t>(1, streams);
	epoch++;
	successes = 0;
	changed_at = calm_since = now;
	peak = previous_peak = 0;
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
	CutTo(Limit() / 2, now);
	cuts = std::max(cuts, kCutsWhenSlow);
}

void Governor::Release(const Permit &permit, Outcome outcome, int64_t now, int64_t retry_after_ms) {
	Age(now);
	in_flight--;
	released_at = now;
	if (outcome == Outcome::THROTTLED) {
		if (permit.epoch == epoch) {
			CutTo(std::min(Limit(), std::max(peak, previous_peak)) / 2, now);
			cuts = std::min(cuts + 1, kMostCuts);
			throttles++;
			throttled = true;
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
		changed_at = std::max(changed_at, not_before);
		calm_since = std::max(calm_since, not_before);
		return;
	}
	if (outcome != Outcome::SUCCESS || permit.epoch != epoch) {
		return;
	}
	throttles = 0;
	if (window != 0 && ++successes >= SuccessesPerStream()) {
		Grow(now);
	}
}

SharedGovernor &Governors::Of(const Origin &origin, const std::string &login) {
	std::lock_guard<std::mutex> guard(lock);
	auto &governor = governors[{origin.Base(), login}];
	if (!governor) {
		governor.reset(new SharedGovernor(ceiling));
		if (streams) {
			governor->governor.AddScan(streams);
		}
	}
	return *governor;
}

} // namespace http
} // namespace datazoo
