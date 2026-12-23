#pragma once
// A login for Exchange, from a TokenStore and a Grant.
#include "datazoo/oauth2/token_store.hpp"

namespace datazoo {
namespace oauth2 {

//! "Bearer <token>" for one origin. Exchange never asks it for another one. `store` and `grant` must outlive it.
class TokenLogin : public http::Authenticator {
public:
	//! `identity`: see LoginIdentity.
	TokenLogin(http::Origin origin, std::string identity, TokenStore &store, Grant &grant, Reuse reuse = Reuse());
	const http::Origin &For() const override;
	//! Throws LoginError.
	std::string Authorization(const std::string &rejected, const http::Canceller &canceller) override;
	std::string Identity() const override;

private:
	http::Origin origin;
	std::string identity;
	TokenStore &store;
	Grant &grant;
	Reuse reuse;
};

} // namespace oauth2
} // namespace datazoo
