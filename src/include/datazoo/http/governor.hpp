#pragma once
// How many requests one login on one site gets at a time.
// Times are milliseconds of any monotonic clock. Not synchronised: the caller holds its lock.
#include "datazoo/http/request.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <utility>

namespace datazoo {
namespace http {

//! What the numbers of several active scans mean together.
enum class Ceiling {
	LARGEST, // what each scan could use; the site's own limits do the rest
	SMALLEST // what each scan allows: a user who says "one at a time" gets that, whoever else is active
};

class Governor {
public:
	explicit Governor(Ceiling ceiling = Ceiling::LARGEST) : ceiling(ceiling) {
	}
	//! A scan announces how many streams it may use; the largest active one is the ceiling, or the smallest (see Ceiling).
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
	Ceiling ceiling;
	std::multiset<uint32_t> scans;
	uint32_t window = 0;
	uint32_t in_flight = 0;
	uint32_t successes = 0;
	uint32_t cuts = 0;       // lately; every one makes the way back longer
	int64_t calm_since = 0;  // since the last cut and its pause, or since one was forgiven
	uint32_t peak = 0, previous_peak = 0; // requests in flight, in this and the last span of time
	int64_t span_start = 0;
	uint32_t throttles = 0; // in a row, for the backoff without Retry-After
	int64_t released_at = INT64_MIN; // the last request ended
	uint64_t epoch = 0;     // raised by every cut
	bool throttled = false; // the window comes from a 429 or 503, not from slow answers
	int64_t changed_at = 0; // the window, for its recovery by time; not before a pause is over

	void CutTo(uint32_t streams, int64_t now);
	//! Forgets what is long ago.
	void Age(int64_t now);
	uint32_t SuccessesPerStream() const;
	//! One more stream, or no window any more.
	void Grow(int64_t now);
	int64_t not_before = INT64_MIN;
};

//! Shared by all requests of one login to one site; see Governors.
struct SharedGovernor {
	explicit SharedGovernor(Ceiling ceiling = Ceiling::LARGEST) : governor(ceiling) {
	}
	std::mutex lock;
	Governor governor;
};

//! The governors of a process. Thread-safe. A quota belongs to a login, so a login that is told to wait holds up no other one.
class Governors {
public:
	//! `streams`: announced for every governor (Governor::AddScan); 0: each scan announces its own.
	explicit Governors(uint32_t streams = 0, Ceiling ceiling = Ceiling::LARGEST) : streams(streams), ceiling(ceiling) {
	}
	//! `login`: Authenticator::Identity of whom the request is for. That includes the requests for its tokens; empty is for requests that
	//! are for nobody in particular. The governor stays: a pause outlives the query that ran into it.
	SharedGovernor &Of(const Origin &origin, const std::string &login);

private:
	const uint32_t streams;
	const Ceiling ceiling;
	std::mutex lock;
	std::map<std::pair<std::string, std::string>, std::unique_ptr<SharedGovernor>> governors;
};

} // namespace http
} // namespace datazoo
