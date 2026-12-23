#include "datazoo/oauth2/token_store.hpp"

#include "datazoo/oauth2/provider.hpp"

#include <algorithm>

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace datazoo {
namespace oauth2 {

namespace {
constexpr std::chrono::milliseconds kAsk {10}; // how often a wait asks whether to stop
constexpr size_t kSpentTokens = 4096;

int64_t ProcessId() {
#ifdef _WIN32
	return _getpid();
#else
	return getpid();
#endif
}

std::string SpentKey(const std::string &identity, const std::string &refresh_token) {
	LoginParts parts;
	parts.provider = "spent";
	parts.site = identity;
	parts.login = refresh_token;
	return LoginIdentity(parts);
}
} // namespace

TokenStore::TokenStore(size_t max_logins_p, http::Clock &clock_p, std::function<int64_t()> process_p)
    : max_logins(max_logins_p), clock(clock_p), process(process_p ? std::move(process_p) : ProcessId), owner(process()) {
}

void TokenStore::ForgetParent() {
	const auto now = process();
	if (now != owner) {
		owner = now;
		for (auto &login : logins) {
			login.second.fetch = 0; // that thread stayed in the parent; its refresh token stays spent
		}
	}
}

TokenStore::Entry &TokenStore::Find(const std::string &identity) {
	if (!logins.count(identity) && logins.size() >= max_logins) {
		auto oldest = logins.end();
		for (auto it = logins.begin(); it != logins.end(); ++it) {
			if (!it->second.fetch && (oldest == logins.end() || it->second.used < oldest->second.used)) {
				oldest = it;
			}
		}
		if (oldest != logins.end()) {
			logins.erase(oldest);
		}
	}
	auto &entry = logins[identity];
	entry.used = clock.Now();
	return entry;
}

bool TokenStore::Fresh(const Entry &entry) {
	return !entry.tokens.access_token.empty() &&
	       (entry.tokens.expires_in <= 0 || (clock.Now() < entry.expires && clock.UnixSeconds() < entry.expires_unix));
}

void TokenStore::Put(Entry &entry, const TokenAnswer &tokens) {
	auto refresh = tokens.refresh_token.empty() ? entry.tokens.refresh_token : tokens.refresh_token;
	entry.tokens = tokens;
	entry.tokens.refresh_token = std::move(refresh);
	// early, so that a token does not end during a request
	const auto usable = tokens.expires_in > 120 ? tokens.expires_in - 60 : tokens.expires_in / 2;
	entry.failed = 0;
	entry.fetched_at = clock.Now();
	entry.expires = clock.Now() + std::chrono::seconds(usable);
	entry.expires_unix = clock.UnixSeconds() + usable;
}

std::string TokenStore::AccessToken(const std::string &identity, const std::string &rejected, const http::Canceller &canceller,
                                    Grant &grant, const Reuse &reuse) {
	uint64_t waited_for = 0;
	while (true) {
		uint64_t mine = 0;
		std::string refresh_token;
		{
			Guard guard(lock);
			ForgetParent();
			auto &entry = Find(identity);
			if (Fresh(entry) && entry.tokens.access_token != rejected && clock.Now() - entry.fetched_at < reuse.age) {
				return entry.tokens.access_token;
			}
			if (entry.failed && (entry.failed == waited_for || clock.Now() - entry.failed_at < reuse.failure)) {
				throw LoginError(entry.problem, entry.text, entry.error, entry.status);
			}
			if (entry.fetch) {
				waited_for = entry.fetch;
			} else {
				mine = entry.fetch = ++fetches;
				refresh_token = entry.tokens.refresh_token;
			}
		}
		if (!mine) {
			if (canceller.Stopped()) {
				throw LoginError(LoginProblem::CANCELLED, "cancelled while waiting for an access token");
			}
			if (clock.Now() >= canceller.deadline) {
				throw LoginError(LoginProblem::DEADLINE, "no access token in time");
			}
			clock.Sleep(kAsk);
			continue;
		}

		//! False if the fetch is not the current one any more: a login, a Forget or a fork came in between.
		auto current = [&](const std::function<void(Entry &)> &with) {
			Guard guard(lock);
			auto it = logins.find(identity);
			if (it == logins.end() || it->second.fetch != mine) {
				return false;
			}
			with(it->second);
			return true;
		};
		const auto finish = [](Entry &entry) { entry.fetch = 0; };
		try {
			const auto result = grant.Fetch(refresh_token, canceller);
			if (current([&](Entry &entry) { Put(entry, result.tokens); })) {
				if (result.rotated) { // before the next fetch can start, so that the product gets them in their order
					grant.Rotated(result.tokens.refresh_token);
				}
				current(finish);
				return result.tokens.access_token;
			}
		} catch (LoginError &e) {
			const bool own = e.problem == LoginProblem::CANCELLED || e.problem == LoginProblem::DEADLINE; // concerns this caller only
			const bool still = current([&](Entry &entry) {
				entry.fetch = 0;
				if (!own) {
					entry.failed = mine;
					entry.failed_at = clock.Now();
					entry.problem = e.problem;
					entry.text = e.what();
					entry.error = e.error;
					entry.status = e.status;
				}
			});
			if (still || own) {
				throw;
			}
		} catch (...) {
			current(finish);
			throw;
		}
	}
}

void TokenStore::Seed(const std::string &identity, const TokenAnswer &tokens) {
	Guard guard(lock);
	ForgetParent();
	auto &entry = Find(identity);
	entry.fetch = 0;
	entry.tokens = TokenAnswer();
	Put(entry, tokens);
}

void TokenStore::Forget(const std::string &identity) {
	Guard guard(lock);
	logins.erase(identity);
}

size_t TokenStore::Logins() {
	Guard guard(lock);
	return logins.size();
}

bool TokenStore::Spend(const std::string &identity, const std::string &refresh_token) {
	auto key = SpentKey(identity, refresh_token);
	Guard guard(lock);
	if (!spent.insert(key).second) {
		return false;
	}
	spent_order.push_back(std::move(key));
	if (spent_order.size() > kSpentTokens) {
		spent.erase(spent_order.front());
		spent_order.pop_front();
	}
	return true;
}

void TokenStore::Unspend(const std::string &identity, const std::string &refresh_token) {
	const auto key = SpentKey(identity, refresh_token);
	Guard guard(lock);
	if (spent.erase(key)) {
		spent_order.erase(std::find(spent_order.begin(), spent_order.end(), key));
	}
}

bool TokenStore::Spent(const std::string &identity, const std::string &refresh_token) {
	const auto key = SpentKey(identity, refresh_token);
	Guard guard(lock);
	return spent.count(key) != 0;
}

} // namespace oauth2
} // namespace datazoo
