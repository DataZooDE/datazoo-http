#pragma once
// The token requests themselves: what is sent, what may be sent again, and what an answer means for the login.
#include "datazoo/http/redactor.hpp"
#include "datazoo/oauth2/provider.hpp"
#include "datazoo/oauth2/token_store.hpp"

namespace datazoo {
namespace oauth2 {

//! How token requests go out.
struct TokenAccess {
	http::ExchangeParts parts;          // with the governor of this login on the token endpoint's origin, see Governors
	http::Redactor *redactor = nullptr; // learns every secret before it is sent and every token that comes back
	std::chrono::milliseconds timeout {60000}; // for one request. A single-use one gets it all, even if the caller has less time left
	http::Policy policy;                // retries, delays, observe. An observer sees the request with its secrets
	//! Authenticator::Identity of the login that uses the token: a token request that may be repeated then shares its connection
	//! with that login's requests to the same origin. Empty: a connection of its own.
	std::string identity;
};

//! The code is sent again only if the site cannot have seen it. Throws LoginError; tokens.refresh_token may be empty.
TokenAnswer ExchangeCode(const TokenAccess &access, const Provider &provider, const Client &client, const PendingLogin &login,
                         const std::string &code, const http::Canceller &canceller);

//! For grants that have no class here: a signed assertion, a token exchange, a device code. `grant`: grant_type and what belongs to
//! it. `repeat`: SAFE, or NEVER for what works once; that is sent again only if the site cannot have seen it. Throws LoginError.
TokenAnswer RequestToken(const TokenAccess &access, const Provider &provider, const Client &client, const Params &grant, http::Repeat repeat,
                         const http::Canceller &canceller);

class ClientCredentialsGrant : public Grant {
public:
	ClientCredentialsGrant(TokenAccess access, Provider provider, Client client);
	Result Fetch(const std::string &refresh_token, const http::Canceller &canceller) override;

private:
	TokenAccess access;
	Provider provider;
	Client client;
};

class RefreshGrant : public Grant {
public:
	//! The refresh token as it is stored now, if it belongs to this login, else empty: another process may have renewed it. May throw.
	using Stored = std::function<std::string()>;
	//! See Grant::Rotated.
	using Keep = std::function<void(const std::string &refresh_token)>;

	RefreshGrant(TokenAccess access, Provider provider, Client client, TokenStore &store, std::string identity, Stored stored, Keep keep);
	Result Fetch(const std::string &refresh_token, const http::Canceller &canceller) override;
	void Rotated(const std::string &refresh_token) override;

private:
	std::string Unused(const std::string &live);

	TokenAccess access;
	Provider provider;
	Client client;
	TokenStore &store;
	std::string identity;
	Stored stored;
	Keep keep;
};

} // namespace oauth2
} // namespace datazoo
