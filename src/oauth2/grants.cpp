#include "datazoo/oauth2/grants.hpp"

#include <algorithm>

namespace datazoo {
namespace oauth2 {

using http::Attempt;
using http::Failure;
using http::Sent;
using std::chrono::milliseconds;

namespace {
constexpr milliseconds kAsk {10}; // how often a wait asks whether to stop
const char *const kTokenRequest = "the token request";

//! The client's proof in a header, for the token endpoint only.
class ClientLogin : public http::Authenticator {
public:
	ClientLogin(http::Origin origin, std::string value, std::string identity)
	    : origin(std::move(origin)), value(std::move(value)), identity(std::move(identity)) {
	}
	const http::Origin &For() const override {
		return origin;
	}
	std::string Authorization(const std::string &, const http::Canceller &) override {
		return value;
	}
	std::string Identity() const override {
		if (!identity.empty()) {
			return identity;
		}
		LoginParts parts;
		parts.provider = "client";
		parts.login = value;
		return LoginIdentity(parts);
	}

private:
	http::Origin origin;
	std::string value, identity;
};

//! What happens to the site if it gets the same request twice.
enum class Twice { HARMLESS, NEVER };

struct Reply {
	Attempt attempt;                  // the last one
	std::vector<std::string> secrets; // of its request
	bool out_of_time = false;         // the caller's deadline, not ours
};

Attempt NotSent(Failure failure, const char *error) {
	Attempt a;
	a.failure = failure;
	a.error = error;
	return a;
}

bool Dropped(const Attempt &a) {
	return a.failure == Failure::RESOLVE || a.failure == Failure::CONNECT || a.failure == Failure::SEND || a.failure == Failure::RECEIVE;
}

//! One attempt that is not repeated by Exchange. `before`: what to report if there is no time for this one.
Attempt SendOnce(http::Exchange &exchange, const TokenAccess &access, const http::Canceller &canceller, Attempt before) {
	auto &clock = access.parts.clock;
	while (true) {
		const auto step = exchange.Advance();
		if (step.done) {
			return exchange.Take().attempt;
		}
		// nothing is sent yet: the site asked for a pause
		if (step.due > canceller.deadline) {
			return before;
		}
		for (auto now = clock.Now(); now < step.due && !canceller.Stopped(); now = clock.Now()) {
			clock.Sleep(std::min(kAsk, std::max(milliseconds(1), std::chrono::duration_cast<milliseconds>(step.due - now))));
		}
	}
}

//! Sends the request until there is an answer worth judging. `may_be_used`: whether the site can have seen what is in it, also when
//! this throws.
Reply Ask(const TokenAccess &access, const Provider &provider, const Client &client, const Params &grant, Twice twice,
          const http::Canceller &canceller, bool &may_be_used) {
	auto &clock = access.parts.clock;
	const auto &policy = access.policy;
	Reply reply;
	reply.attempt = NotSent(Failure::DEADLINE, "there is no time left");
	auto delay = policy.first_delay;
	for (int number = 1;; number++) {
		if (clock.Now() >= canceller.deadline) {
			reply.out_of_time = true;
			return reply;
		}
		auto r = MakeTokenRequest(provider, client, grant); // each time: an assertion works once
		reply.secrets = r.secrets;
		if (access.redactor) {
			for (auto &secret : r.secrets) {
				access.redactor->Add(secret);
			}
		}
		const bool by_exchange = twice == Twice::HARMLESS && !client.assertion;
		r.request.repeat = by_exchange ? http::Repeat::SAFE : http::Repeat::NEVER;
		http::Canceller sending = canceller;
		sending.deadline = clock.Now() + access.timeout; // what went out is worth its answer
		const bool callers_time = canceller.deadline < sending.deadline;
		if (twice == Twice::HARMLESS) {
			sending.deadline = std::min(sending.deadline, canceller.deadline);
		}
		ClientLogin login(r.request.origin, r.authorization, access.identity);
		http::Exchange exchange(access.parts, std::move(r.request), sending, policy, r.authorization.empty() && access.identity.empty() ? nullptr : &login);
		may_be_used = true;
		auto &a = reply.attempt;
		a = by_exchange ? exchange.Run().attempt : SendOnce(exchange, access, canceller, a);
		reply.out_of_time = a.failure == Failure::DEADLINE && callers_time;
		const int status = a.Answered() ? a.response.status : 0;
		const auto judged = a.Answered() ? policy.Judge(a) : http::Judgement();
		const bool refused = judged.verdict == http::Verdict::REFUSED;
		const bool not_seen = refused || (!a.Answered() && a.sent == Sent::NO);
		may_be_used = !not_seen;
		const bool again = refused || (not_seen && Dropped(a)) ||
		                   (twice == Twice::HARMLESS && (Dropped(a) || judged.verdict == http::Verdict::FAILED));
		if (by_exchange || !again || number > policy.max_retries) {
			return reply;
		}
		if (judged.throttled || status == 502 || status == 504) {
			continue; // the governor holds the next one back; 502 and 504: another machine answers
		}
		const auto due = clock.Now() + delay;
		delay = std::min(delay * 2, policy.longest_delay);
		if (due > canceller.deadline) {
			return reply;
		}
		while (clock.Now() < due) {
			if (canceller.Stopped()) {
				may_be_used = false;
				a = NotSent(Failure::CANCELLED, "cancelled");
				return reply;
			}
			clock.Sleep(kAsk);
		}
	}
}

bool NeedsUser(const std::string &code) {
	for (auto c : {"invalid_grant", "expired_token", "interaction_required", "login_required", "consent_required", "account_selection_required"}) {
		if (code == c) {
			return true;
		}
	}
	return false;
}

//! The tokens of an answer, or a LoginError. `what`: "the refresh". `may_be_used` is corrected if the answer shows that the site did
//! not act.
TokenAnswer Judge(const TokenAccess &access, const Provider &provider, const Reply &reply, const std::string &what, Twice twice,
                  bool &may_be_used) {
	const auto &a = reply.attempt;
	const auto name = provider.name.empty() ? std::string("the site") : provider.name;
	const int status = a.Answered() ? a.response.status : 0;
	const bool ok = status >= 200 && status < 300;
	std::string why = a.Answered() ? "HTTP " + std::to_string(status) : CleanText(a.error, reply.secrets);
	if (ok) {
		TokenAnswer tokens;
		if (ParseTokenAnswer(a.response.body, tokens, why)) {
			if (tokens.expires_in <= 0) {
				tokens.expires_in = provider.default_lifetime;
			}
			if (access.redactor) {
				access.redactor->Add(tokens.access_token);
				access.redactor->Add(tokens.refresh_token);
			}
			return tokens;
		}
	}
	const auto error = a.Answered() ? ParseErrorAnswer(a.response.body, reply.secrets, provider.error_codes) : OAuthError();
	if (error.Known() && error.code != "server_error" && error.code != "temporarily_unavailable") {
		may_be_used = false;
		const bool user = NeedsUser(error.code);
		throw LoginError(user ? LoginProblem::NEEDS_LOGIN : LoginProblem::REFUSED,
		                 name + " refused " + what + " (" + error.Text() + ")" + (user ? ": a new login is needed" : ""), error, status);
	}
	const bool no_tokens = provider.errors_keep_refresh_token && what == "the refresh" && a.Answered() &&
	                       a.response.body.find("access_token") == std::string::npos;
	if ((status >= 300 && status < 500) || no_tokens) {
		may_be_used = false;
	}
	if (may_be_used && twice == Twice::NEVER) {
		const auto lost = what == "the login"     ? ", so the code may be used up: a new login is needed"
		                  : what == kTokenRequest ? ", so it may have worked and does not work twice: a new login is needed"
		                                          : ", so the refresh token may be used up: a new login is needed";
		throw LoginError(LoginProblem::LOST, "the answer of " + name + " to " + what + " was lost (" + why + ")" + lost, error, status);
	}
	if (a.failure == Failure::CANCELLED) {
		throw LoginError(LoginProblem::CANCELLED, what + " at " + name + " was cancelled", error, status);
	}
	if (reply.out_of_time) {
		throw LoginError(LoginProblem::DEADLINE, "no time left for " + what + " at " + name + " (" + why + ")", error, status);
	}
	if (status >= 400 && status < 500 && status != 408 && status != 429) {
		throw LoginError(LoginProblem::REFUSED, name + " refused " + what + " (" + why + ")", error, status);
	}
	throw LoginError(LoginProblem::UNAVAILABLE, name + " gave no usable answer to " + what + " (" + why + "); try again later", error, status);
}
} // namespace

TokenAnswer ExchangeCode(const TokenAccess &access, const Provider &provider, const Client &client, const PendingLogin &login,
                         const std::string &code, const http::Canceller &canceller) {
	Params grant = {{"grant_type", "authorization_code"}, {"code", code}, {"redirect_uri", login.redirect_uri}};
	if (!login.verifier.empty()) {
		grant.emplace_back("code_verifier", login.verifier);
	}
	bool may_be_used = false;
	const auto reply = Ask(access, provider, client, grant, Twice::NEVER, canceller, may_be_used);
	return Judge(access, provider, reply, "the login", Twice::NEVER, may_be_used);
}

TokenAnswer RequestToken(const TokenAccess &access, const Provider &provider, const Client &client, const Params &grant, http::Repeat repeat,
                         const http::Canceller &canceller) {
	const auto twice = repeat == http::Repeat::SAFE ? Twice::HARMLESS : Twice::NEVER;
	bool may_be_used = false;
	const auto reply = Ask(access, provider, client, grant, twice, canceller, may_be_used);
	return Judge(access, provider, reply, kTokenRequest, twice, may_be_used);
}

ClientCredentialsGrant::ClientCredentialsGrant(TokenAccess access_p, Provider provider_p, Client client_p)
    : access(std::move(access_p)), provider(std::move(provider_p)), client(std::move(client_p)) {
}

Grant::Result ClientCredentialsGrant::Fetch(const std::string &, const http::Canceller &canceller) {
	Params grant = {{"grant_type", "client_credentials"}};
	if (!client.scope.empty()) {
		grant.emplace_back("scope", client.scope);
	}
	bool may_be_used = false;
	const auto reply = Ask(access, provider, client, grant, Twice::HARMLESS, canceller, may_be_used);
	Result out;
	out.tokens = Judge(access, provider, reply, kTokenRequest, Twice::HARMLESS, may_be_used);
	out.tokens.refresh_token.clear(); // the credentials are the login
	return out;
}

RefreshGrant::RefreshGrant(TokenAccess access_p, Provider provider_p, Client client_p, TokenStore &store_p, std::string identity_p,
                           Stored stored_p, Keep keep_p)
    : access(std::move(access_p)), provider(std::move(provider_p)), client(std::move(client_p)), store(store_p),
      identity(std::move(identity_p)), stored(std::move(stored_p)), keep(std::move(keep_p)) {
}

//! A refresh token that this process has not used up, or empty. One in the product's storage that was never sent from here is the
//! newer one: what this process renewed itself has replaced a token it did send.
std::string RefreshGrant::Unused(const std::string &live) {
	const auto now = stored ? stored() : std::string();
	for (auto &token : {now, live}) {
		if (!token.empty() && !store.Spent(identity, token)) {
			return token;
		}
	}
	return std::string();
}

Grant::Result RefreshGrant::Fetch(const std::string &live, const http::Canceller &canceller) {
	const auto twice = provider.refresh_tokens_rotate ? Twice::NEVER : Twice::HARMLESS;
	auto token = Unused(live);
	if (token.empty() && twice == Twice::HARMLESS) { // refused before, but perhaps not for good: consent may have been given since
		token = !live.empty() ? live : stored ? stored() : std::string();
	}
	for (int number = 1;; number++) {
		// Marked before it is sent: a child process or a thread that never comes back must not lead to a second use.
		if (token.empty() || (twice == Twice::NEVER && !store.Spend(identity, token))) {
			throw LoginError(LoginProblem::NEEDS_LOGIN, "the last refresh token for " + (provider.name.empty() ? "the site" : provider.name) +
			                                                " has been used up or refused: a new login is needed");
		}
		bool may_be_used = false;
		Result out;
		try {
			const auto reply = Ask(access, provider, client, {{"grant_type", "refresh_token"}, {"refresh_token", token}}, twice, canceller, may_be_used);
			out.tokens = Judge(access, provider, reply, "the refresh", twice, may_be_used);
		} catch (LoginError &e) {
			if (e.error.code == "invalid_grant") {
				store.Spend(identity, token);
				const auto other = number == 1 ? Unused(live) : std::string(); // another process may have been faster
				if (!other.empty()) {
					token = other;
					continue;
				}
			} else if (!may_be_used) {
				store.Unspend(identity, token);
			}
			throw;
		} catch (...) {
			if (!may_be_used) {
				store.Unspend(identity, token);
			}
			throw;
		}
		out.rotated = !out.tokens.refresh_token.empty() && out.tokens.refresh_token != token;
		if (out.rotated) {
			store.Spend(identity, token);
		} else {
			store.Unspend(identity, token);
			out.tokens.refresh_token = token;
		}
		return out;
	}
}

void RefreshGrant::Rotated(const std::string &refresh_token) {
	if (keep) {
		keep(refresh_token);
	}
}

} // namespace oauth2
} // namespace datazoo
