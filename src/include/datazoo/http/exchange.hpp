#pragma once
// The loop around an attempt: permit, connection, attempt, judge, wait, repeat.
#include "datazoo/http/governor.hpp"
#include "datazoo/http/pool.hpp"
#include "datazoo/http/transport.hpp"

#include <limits>

namespace datazoo {
namespace http {

//! The login for one origin. Exchange asks it only for requests to that origin.
class Authenticator {
public:
	virtual ~Authenticator() = default;
	virtual const Origin &For() const = 0;
	//! The value of the Authorization header; empty for none. `rejected`: the value a site has just refused with 401, or empty.
	//! Returning the same value again means there is no better one. May throw; the exception reaches the caller of Exchange.
	virtual std::string Authorization(const std::string &rejected, const Canceller &canceller) = 0;
	//! Whose login it is, as a hash; part of the pool key.
	virtual std::string Identity() const = 0;
};

//! What a repeat could change about an answer.
enum class Verdict {
	FINAL,  // nothing
	FAILED, // the site may or may not have acted: repeated if Request::repeat allows a second time
	REFUSED // the site has not acted: repeated unless Request::repeat is NEVER. A 401 only if there is a better login, and then once
};
struct Judgement {
	Verdict verdict = Verdict::FINAL;
	//! All requests to the site slow down and pause. False for a limit that concerns this request only, such as one per object.
	bool throttled = false;
};
//! 429 and 503 are throttled. 429 is REFUSED; 502, 503 and 504 are FAILED (a gateway may send them after the site has acted); everything
//! else is FINAL.
Judgement JudgeByStatus(const Attempt &answered);

struct Policy {
	int max_retries = 5;
	std::chrono::milliseconds first_delay {500};
	std::chrono::milliseconds longest_delay {30000};
	//! A longer Retry-After is cut to this.
	std::chrono::milliseconds longest_retry_after {60000};
	//! A request that would have to wait longer than this for one pause, or for its turn, ends instead: with the answer that it has, or
	//! with DEADLINE and the reason. For a caller whose user named a time-out.
	std::chrono::milliseconds longest_wait = std::chrono::milliseconds::max();
	//! Waits neither for a pause of the governor nor for a turn, and tells it nothing: for the few requests that clean up.
	bool at_once = false;
	//! Retry-After replaces the own delay, also with 0. True: only if it is longer.
	bool retry_after_only_lengthens = false;
	//! Spreads the own delays: 0.25 is up to a quarter more or less. Never a time that the site named.
	double jitter = 0;
	//! For requests that cost money each time: how many attempts may end without an answer although the request may have arrived. The
	//! one that a connection closed while idle gets again counts, too. 2: at most one repeat after a lost answer, however many
	//! `max_retries` allows for other reasons.
	int most_lost = std::numeric_limits<int>::max();
	//! Judges every answer; empty: JudgeByStatus. A request without an answer is not judged, as Request::repeat says what to do.
	std::function<Judgement(const Attempt &answered)> judge;
	//! Asked before a repeat: true hands the attempt to the caller instead (a page that is too heavy will not get lighter).
	std::function<bool(const Attempt &attempt, int number)> give_up;
	//! Asked about an answer 401 before the login is asked for a better one: false keeps the answer, as when the token is good but
	//! lacks a right. Empty: always asked. It does not let a request be sent again that must not be.
	std::function<bool(const Attempt &answered)> renew;
	//! Told about every attempt, for a log. On the thread that sent it; must not throw.
	std::function<void(const Request &request, const Attempt &attempt)> observe;

	Judgement Judge(const Attempt &answered) const {
		return judge ? judge(answered) : JudgeByStatus(answered);
	}
};

struct Outcome {
	Attempt attempt; // the last one
	int attempts = 0;
	Governor::Permit permit; // of the last attempt, for Governor::Slow
};

class Clock {
public:
	virtual ~Clock() = default;
	virtual TimePoint Now() = 0;
	//! Seconds since 1970, for a Retry-After that names a date.
	virtual int64_t UnixSeconds() = 0;
	virtual void Sleep(std::chrono::milliseconds time) = 0;
	static Clock &System();
};

struct ExchangeParts {
	Transport &transport;
	ConnectionPool &pool;
	SharedGovernor &governor;
	Clock &clock;
};

//! One request until it is answered or given up. Advance() never sleeps, so a scan can put the pause anywhere but on a thread.
class Exchange {
public:
	//! Throws std::invalid_argument for a request that must not go out. `login` may be null.
	Exchange(ExchangeParts parts, Request request, Canceller canceller, Policy policy = Policy(), Authenticator *login = nullptr);

	struct Step {
		bool done = false;
		TimePoint due; // not done: call again then
	};
	//! At most one attempt.
	Step Advance();
	//! After done.
	Outcome Take();
	//! Advance until done, sleeping in between.
	Outcome Run();

private:
	//! May the site act on the request twice?
	bool Repeatable() const {
		return request.repeat == Repeat::SAFE || request.repeat == Repeat::IDEMPOTENT;
	}
	std::string Login(const std::string &bad);
	Step Finish(Attempt attempt);
	Step WaitFor(std::chrono::milliseconds pause);
	bool MayRepeat(const Attempt &attempt, Verdict verdict) const;
	std::chrono::milliseconds OwnDelay() const;
	//! What Retry-After says within the limits of the policy; negative without one.
	std::chrono::milliseconds Asked(const Attempt &answered, std::chrono::milliseconds own) const;

	ExchangeParts parts;
	Request request;
	Canceller canceller;
	Policy policy;
	Authenticator *login;
	std::string authorization;
	bool have_authorization = false;
	bool renewed = false;
	TimePoint waits_since = TimePoint::max(); // for a permit
	int attempts = 0;
	int failed_handshakes = 0;
	int lost = 0; // attempts, see Policy::most_lost
	Governor::Permit last_permit;
	bool finished = false;
	TimePoint not_before = TimePoint::min();
	Attempt last;
	bool refused = false; // the last one: the site did not act on it
};

//! Seconds or an HTTP date; negative if it is neither.
std::chrono::milliseconds ParseRetryAfter(const std::string &value, int64_t unix_seconds);

} // namespace http
} // namespace datazoo
