#pragma once
// The tokens of a process, per login. Thread-safe.
#include "datazoo/http/exchange.hpp"
#include "datazoo/oauth2/token_answer.hpp"

#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>

namespace datazoo {
namespace oauth2 {

//! How a login gets its next access token. Called by one thread at a time per login, without a lock held.
class Grant {
public:
	virtual ~Grant() = default;
	struct Result {
		TokenAnswer tokens;   // expires_in 0: usable until the site refuses it
		bool rotated = false; // tokens.refresh_token is new
	};
	//! `refresh_token`: the newest one the store knows, or empty. Throws LoginError.
	virtual Result Fetch(const std::string &refresh_token, const http::Canceller &canceller) = 0;
	//! A new refresh token is in the store and should be kept where the login came from. On the thread that fetched it, before the next
	//! fetch of this login starts; must not throw.
	virtual void Rotated(const std::string &refresh_token) {
		(void)refresh_token;
	}
};

//! What a caller accepts instead of asking the site again. The default: a token until it ends, a failure never.
struct Reuse {
	std::chrono::milliseconds failure {0};              // a login that failed is not tried again so soon; its error is repeated
	http::TimePoint::duration age = http::TimePoint::duration::max(); // of a token since it was fetched
};

class TokenStore {
public:
	//! `process`: the id of this process; for tests. After a fork the child keeps the tokens, but not the fetches of threads it does
	//! not have. As with ConnectionPool, a fork while another thread is inside a call leaves the lock taken.
	explicit TokenStore(size_t max_logins = 256, http::Clock &clock = http::Clock::System(), std::function<int64_t()> process = nullptr);

	//! A usable access token. One thread per login fetches it, a minute before the old one ends; the others wait and share its
	//! failure, unless that thread was only cancelled. `rejected`: the token a site has just refused, or empty.
	std::string AccessToken(const std::string &identity, const std::string &rejected, const http::Canceller &canceller, Grant &grant,
	                        const Reuse &reuse = Reuse());

	//! After a login. A fetch still under way for the old tokens no longer counts.
	void Seed(const std::string &identity, const TokenAnswer &tokens);
	void Forget(const std::string &identity);
	size_t Logins();

	//! Marks a refresh token as sent; false if it was already. Kept as a hash, and longer than the login itself.
	bool Spend(const std::string &identity, const std::string &refresh_token);
	//! It was not used after all.
	void Unspend(const std::string &identity, const std::string &refresh_token);
	bool Spent(const std::string &identity, const std::string &refresh_token);

private:
	struct Entry {
		TokenAnswer tokens;
		http::TimePoint expires;
		int64_t expires_unix = 0; // also by the wall clock: the other one may stand still while the computer sleeps
		http::TimePoint used;
		uint64_t fetch = 0;       // number of the fetch under way, 0: none
		uint64_t failed = 0;      // number of the last fetch that failed for everybody
		http::TimePoint failed_at, fetched_at;
		LoginProblem problem = LoginProblem::UNAVAILABLE;
		std::string text;
		OAuthError error;
		int status = 0;
	};
	using Guard = std::lock_guard<std::mutex>;
	void ForgetParent();
	Entry &Find(const std::string &identity);
	bool Fresh(const Entry &entry);
	void Put(Entry &entry, const TokenAnswer &tokens);

	const size_t max_logins;
	http::Clock &clock;
	std::function<int64_t()> process;
	int64_t owner;
	std::mutex lock;
	uint64_t fetches = 0;
	std::map<std::string, Entry> logins;
	std::set<std::string> spent;
	std::deque<std::string> spent_order;
};

} // namespace oauth2
} // namespace datazoo
