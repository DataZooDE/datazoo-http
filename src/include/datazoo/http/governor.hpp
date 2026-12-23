#pragma once
// How many requests one site gets at a time.
// Times are milliseconds of any monotonic clock. Not synchronised: the caller holds its lock.
#include <cstdint>
#include <mutex>
#include <set>

namespace datazoo {
namespace http {

class Governor {
public:
	//! A scan announces how many streams it may use; the largest active one is the ceiling.
	void AddScan(uint32_t max_streams);
	void RemoveScan(uint32_t max_streams);

	struct Permit {
		uint64_t epoch = 0;
	};
	//! True: go ahead with one HTTP attempt. False: ask again after `wait_ms`.
	//! `brief`: metadata, tokens: bound only by a throttled instance, not by the streams of scans or by slow answers.
	bool TryAcquire(int64_t now, Permit &permit, int64_t &wait_ms, bool brief = false);

	enum class Outcome { SUCCESS, THROTTLED, OTHER };
	//! `retry_after_ms` < 0: the answer named no time.
	void Release(const Permit &permit, Outcome outcome, int64_t now, int64_t retry_after_ms = -1);

	//! The answer to this request took much longer than earlier ones: half the streams, without a pause.
	void Slow(const Permit &permit, int64_t now);

	//! 0 until the first throttle, and again once it has grown past every scan's ceiling.
	uint32_t Window() const {
		return window;
	}
	uint32_t Limit() const;
	uint32_t InFlight() const {
		return in_flight;
	}

private:
	std::multiset<uint32_t> scans;
	uint32_t window = 0;
	uint32_t in_flight = 0;
	uint32_t successes = 0;
	uint32_t throttles = 0; // in a row, for the backoff without Retry-After
	uint64_t epoch = 0;     // raised by every cut
	bool throttled = false; // the window comes from a 429 or 503, not from slow answers
	int64_t changed_at = 0; // the window, for its recovery by time

	//! One more stream, or no window any more.
	void Grow(int64_t now);
	int64_t not_before = INT64_MIN;
};

//! One per site and process, shared by all requests to it.
struct SharedGovernor {
	std::mutex lock;
	Governor governor;
};

} // namespace http
} // namespace datazoo
