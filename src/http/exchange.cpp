#include "datazoo/http/exchange.hpp"

#include <algorithm>
#include <cstring>
#include <random>
#include <stdexcept>
#include <thread>

namespace datazoo {
namespace http {

using std::chrono::milliseconds;

namespace {
constexpr int kHandshakes = 3;                  // in all, for one request
constexpr milliseconds kAsk {10};               // how often a wait asks whether to stop
constexpr milliseconds kClosedWhileIdle {1000}; // a reused connection that fails sooner had been closed by the site

struct SystemClock : Clock {
	TimePoint Now() override {
		return std::chrono::steady_clock::now();
	}
	int64_t UnixSeconds() override {
		return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
	}
	void Sleep(milliseconds time) override {
		std::this_thread::sleep_for(time);
	}
};

int64_t Millis(TimePoint t) {
	return std::chrono::duration_cast<milliseconds>(t.time_since_epoch()).count();
}

Attempt NotSent(Failure failure, std::string error) {
	Attempt a;
	a.failure = failure;
	a.error = std::move(error);
	return a;
}

//! "5 s", "1.5 s"
std::string Seconds(milliseconds time) {
	const auto tenths = (time.count() + 50) / 100;
	return std::to_string(tenths / 10) + (tenths % 10 ? "." + std::to_string(tenths % 10) : "") + " s";
}

//! Gives the permit back, at the latest when the attempt ends with an exception.
class Held {
public:
	Held(SharedGovernor &shared_p, Governor::Permit permit_p, Clock &clock_p, bool held_p)
	    : shared(shared_p), permit(permit_p), clock(clock_p), held(held_p) {
	}
	~Held() {
		Release(Governor::Outcome::OTHER, -1);
	}
	void Release(Governor::Outcome outcome, int64_t retry_after_ms) {
		if (!held) {
			return;
		}
		held = false;
		std::lock_guard<std::mutex> guard(shared.lock);
		shared.governor.Release(permit, outcome, Millis(clock.Now()), retry_after_ms);
	}

private:
	SharedGovernor &shared;
	Governor::Permit permit;
	Clock &clock;
	bool held;
};

//! Days since 1970 of a date in the Gregorian calendar.
int64_t DaysFromDate(int64_t y, int64_t m, int64_t d) {
	y -= m <= 2;
	const int64_t era = y / 400, yoe = y - era * 400;
	const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

bool Digits(const std::string &s, size_t at, size_t n, int64_t &out) {
	out = 0;
	for (size_t i = at; i < at + n; i++) {
		if (s[i] < '0' || s[i] > '9') {
			return false;
		}
		out = out * 10 + (s[i] - '0');
	}
	return true;
}

//! "Tue, 14 Nov 2023 22:13:32 GMT"
bool ParseHttpDate(const std::string &s, int64_t &unix_seconds) {
	static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	int64_t d, y, h, m, sec;
	if (s.size() != 29 || s.substr(3, 2) != ", " || s.substr(25) != " GMT" || s[7] != ' ' || s[11] != ' ' || s[16] != ' ' ||
	    s[19] != ':' || s[22] != ':' || !Digits(s, 5, 2, d) || !Digits(s, 12, 4, y) || !Digits(s, 17, 2, h) ||
	    !Digits(s, 20, 2, m) || !Digits(s, 23, 2, sec) || d < 1 || d > 31 || h > 23 || m > 59 || sec > 60) {
		return false;
	}
	for (int month = 0; month < 12; month++) {
		if (s.compare(8, 3, months + month * 3, 3) == 0) {
			unix_seconds = DaysFromDate(y, month + 1, d) * 86400 + h * 3600 + m * 60 + sec;
			return true;
		}
	}
	return false;
}

//! Of one login on one origin, over one way of reaching it.
std::string PoolKey(const Transport &transport, const Origin &origin, const Authenticator *login) {
	std::string key;
	for (auto &part : {origin.Base(), transport.Identity(origin), login ? login->Identity() : std::string(), std::string(login ? "1" : "0")}) {
		key += std::to_string(part.size()) + ":" + part;
	}
	return key;
}
} // namespace

Clock &Clock::System() {
	static SystemClock clock;
	return clock;
}

milliseconds ParseRetryAfter(const std::string &value, int64_t unix_seconds) {
	int64_t seconds = 0, date = 0;
	if (!value.empty() && value.size() <= 9 && Digits(value, 0, value.size(), seconds)) {
		return std::chrono::seconds(seconds);
	}
	if (ParseHttpDate(value, date)) {
		return std::chrono::seconds(std::max<int64_t>(0, date - unix_seconds));
	}
	return milliseconds(-1);
}

Judgement JudgeByStatus(const Attempt &answered) {
	switch (answered.response.status) {
	case 429:
		return {Verdict::REFUSED, true};
	case 503:
		return {Verdict::FAILED, true};
	case 502:
	case 504:
		return {Verdict::FAILED, false};
	default:
		return {Verdict::FINAL, false};
	}
}

Exchange::Exchange(ExchangeParts parts_p, Request request_p, Canceller canceller_p, Policy policy_p, Authenticator *login_p)
    : parts(parts_p), request(std::move(request_p)), canceller(std::move(canceller_p)), policy(std::move(policy_p)), login(login_p) {
	ValidateRequest(request);
	if (login && login->For() != request.origin) {
		login = nullptr; // credentials stay on their origin
	}
}

std::string Exchange::Login(const std::string &bad) {
	auto value = login->Authorization(bad, canceller);
	if (!IsHeaderValue(value)) { // pasted with its line end, as a rule
		throw std::invalid_argument("the login contains a line break or another control character");
	}
	return value;
}

Exchange::Step Exchange::Finish(Attempt attempt) {
	last = std::move(attempt);
	finished = true;
	Step step;
	step.done = true;
	return step;
}

//! The request may have arrived, but its answer did not.
static bool Lost(const Attempt &a) {
	return (a.failure == Failure::SEND || a.failure == Failure::RECEIVE) && a.sent != Sent::NO;
}

bool Exchange::MayRepeat(const Attempt &a, Verdict verdict) const {
	if (request.repeat == Repeat::NEVER || a.sink_touched || attempts > policy.max_retries ||
	    (Lost(a) && lost >= policy.most_lost) || (policy.give_up && policy.give_up(a, attempts))) {
		return false;
	}
	switch (a.failure) {
	case Failure::NONE:
		return a.response.status != 401 && (verdict == Verdict::REFUSED || (verdict == Verdict::FAILED && Repeatable()));
	case Failure::TLS: // nothing went out; each may have taken the whole connect time-out
		return !a.distrusted && failed_handshakes < kHandshakes;
	case Failure::RESOLVE:
	case Failure::CONNECT:
	case Failure::SEND:
	case Failure::RECEIVE:
		return Repeatable() || a.sent == Sent::NO;
	default:
		return false;
	}
}

milliseconds Exchange::OwnDelay() const {
	auto delay = policy.first_delay;
	for (int i = 1; i < attempts && delay < policy.longest_delay; i++) {
		delay *= 2;
	}
	delay = std::min(delay, policy.longest_delay);
	if (policy.jitter > 0) {
		static thread_local std::minstd_rand random {std::random_device {}()};
		std::uniform_real_distribution<double> spread(-policy.jitter, policy.jitter);
		delay += milliseconds(static_cast<int64_t>(static_cast<double>(delay.count()) * spread(random)));
	}
	return delay;
}

milliseconds Exchange::Asked(const Attempt &answered, milliseconds own) const {
	const auto asked = ParseRetryAfter(answered.response.Header("retry-after"), parts.clock.UnixSeconds());
	if (asked.count() < 0) {
		return asked;
	}
	return std::max(std::min(asked, policy.longest_retry_after), policy.retry_after_only_lengthens ? own : milliseconds(0));
}

Exchange::Step Exchange::WaitFor(milliseconds pause) {
	Step step;
	step.due = parts.clock.Now() + pause;
	not_before = step.due;
	return step;
}

Exchange::Step Exchange::Advance() {
	Step step;
	if (finished) {
		step.done = true;
		return step;
	}
	if (canceller.Stopped()) {
		// what happened to a request that went out before stays known
		auto stopped = NotSent(Failure::CANCELLED, "cancelled");
		stopped.sent = refused ? Sent::NO : last.sent;
		return Finish(std::move(stopped));
	}
	const auto now = parts.clock.Now();
	if (now < not_before) {
		step.due = not_before;
		return step;
	}
	if (now >= canceller.deadline) {
		return Finish(NotSent(Failure::DEADLINE, "no answer in time"));
	}
	if (login && !have_authorization) { // before the permit: it may send requests of its own
		authorization = Login(std::string());
		have_authorization = true;
	}
	Governor::Permit permit;
	int64_t wait_ms = 0;
	bool allowed = policy.at_once;
	if (!allowed) {
		std::lock_guard<std::mutex> guard(parts.governor.lock);
		allowed = parts.governor.governor.TryAcquire(Millis(now), permit, wait_ms, request.brief);
	}
	if (!allowed) {
		if (now + milliseconds(wait_ms) > canceller.deadline) {
			return Finish(attempts ? std::move(last) : NotSent(Failure::DEADLINE, "the site asked for a pause that is longer than the time left"));
		}
		waits_since = std::min(waits_since, now);
		const auto turn = std::chrono::duration_cast<milliseconds>(now - waits_since);
		if (policy.longest_wait < milliseconds::max() && turn + milliseconds(wait_ms) > policy.longest_wait) {
			const auto most = Seconds(policy.longest_wait) + (turn.count() == 0 ? " allowed" : "");
			return Finish(attempts ? std::move(last)
			                       : NotSent(Failure::DEADLINE, turn.count() == 0
			                                     ? request.origin.host + " asked for a pause of " + Seconds(milliseconds(wait_ms)) + ", which is longer than the " + most
			                                     : "it was not this request's turn within " + most + ": too many others to " + request.origin.host));
		}
		return WaitFor(milliseconds(wait_ms));
	}
	waits_since = TimePoint::max();
	Held held(parts.governor, permit, parts.clock, !policy.at_once);
	last_permit = permit;

	// What must not be done twice gets a connection of its own: on a used one, "closed while idle" and "closed after it acted" look
	// the same.
	const bool repeatable = Repeatable();
	const bool pooled = repeatable || (request.pooled && request.repeat == Repeat::NEVER);
	const auto key = pooled ? PoolKey(parts.transport, request.origin, login) : std::string();
	auto lease = pooled ? parts.pool.Take(key, now) : ConnectionPool::Lease();
	bool reused = lease.connection != nullptr;
	Canceller sending = canceller;
	if (request.repeat != Repeat::SAFE && !request.leave_when_stopped) {
		sending.stopped = nullptr; // a write that may have arrived is worth its answer
	}
	HeaderList extra;
	if (!authorization.empty()) {
		extra.emplace_back("Authorization", authorization);
	}
	attempts++;
	Attempt a;
	bool a_lost = false;
	while (true) {
		if (!lease.connection) {
			lease.connection = parts.transport.Open(request.origin);
			lease.opened = parts.clock.Now();
		}
		a = lease.connection->Send(request, extra, sending);
		if (policy.observe) {
			policy.observe(request, a);
		}
		a_lost = Lost(a);
		lost += a_lost;
		const bool dropped = (a.failure == Failure::SEND || a.failure == Failure::RECEIVE) && !a.timed_out && a.response.status == 0 && !a.sink_touched;
		if (repeatable && reused && dropped && !(a_lost && lost >= policy.most_lost) && a.took < kClosedWhileIdle && !canceller.Stopped()) {
			lease = ConnectionPool::Lease();
			reused = false;
			continue;
		}
		break;
	}
	failed_handshakes += a.failure == Failure::TLS;
	const auto judged = a.Answered() ? policy.Judge(a) : Judgement();
	refused = judged.verdict == Verdict::REFUSED || (a.Answered() && a.response.status == 401);
	const auto own = OwnDelay();
	const auto asked = a.Answered() ? Asked(a, own) : milliseconds(-1);
	const bool fine = a.Answered() && a.response.status < 500 && judged.verdict == Verdict::FINAL;
	held.Release(judged.throttled ? Governor::Outcome::THROTTLED
	             : fine           ? Governor::Outcome::SUCCESS
	                              : Governor::Outcome::OTHER,
	             asked.count());
	if (pooled && a.Answered() && a.reusable) {
		parts.pool.Return(key, std::move(lease), parts.clock.Now());
	}
	lease = ConnectionPool::Lease();

	const bool may_renew = repeatable || (request.repeat != Repeat::NEVER && judged.verdict == Verdict::REFUSED);
	if (login && may_renew && !renewed && a.Answered() && a.response.status == 401 && !a.sink_touched &&
	    (!policy.renew || policy.renew(a))) {
		renewed = true;
		auto better = Login(authorization);
		if (better != authorization) {
			authorization = std::move(better);
			attempts--; // a token that ran out is not a failed attempt
			last = std::move(a);
			step.due = parts.clock.Now();
			return step;
		}
	}
	if (!MayRepeat(a, judged.verdict)) {
		return Finish(std::move(a));
	}
	const auto pause = asked.count() < 0 ? own : asked;
	if (parts.clock.Now() + pause > canceller.deadline || pause > policy.longest_wait) {
		return Finish(std::move(a));
	}
	last = std::move(a);
	return WaitFor(pause);
}

Outcome Exchange::Take() {
	if (!finished) {
		throw std::logic_error("Exchange::Take before the exchange was done");
	}
	Outcome out;
	out.attempt = std::move(last);
	out.attempts = attempts;
	out.permit = last_permit;
	return out;
}

Outcome Exchange::Run() {
	while (true) {
		const auto step = Advance();
		if (step.done) {
			return Take();
		}
		for (auto now = parts.clock.Now(); now < step.due && !canceller.Stopped(); now = parts.clock.Now()) {
			parts.clock.Sleep(std::min(kAsk, std::max(milliseconds(1), std::chrono::duration_cast<milliseconds>(step.due - now))));
		}
	}
}

} // namespace http
} // namespace datazoo
