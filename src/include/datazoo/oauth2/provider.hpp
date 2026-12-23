#pragma once
// An OAuth provider described as data, and the requests that follow from it. No DuckDB, no sockets.
#include "datazoo/http/request.hpp"

#include <functional>

namespace datazoo {
namespace oauth2 {

using Params = std::vector<std::pair<std::string, std::string>>;

//! How the client proves who it is at the token endpoint. A client without a secret is public: it sends its id only.
enum class ClientAuthentication {
	BODY,  // client_id and client_secret among the parameters
	BASIC, // Authorization: Basic, encoded as RFC 6749 §2.3.1 says
	NONE,  // always a public client
	ABSENT // the grant itself says who asks, as with a signed assertion of a service: no client_id
};

enum class TokenRequestFormat { FORM, JSON };

struct Provider {
	std::string name; // for messages; "the site" if empty
	std::string authorization_url;
	std::string token_url; // https, or http on a loopback address
	ClientAuthentication client_authentication = ClientAuthentication::BODY;
	//! BASIC: percent-encode the client's id and secret first, as RFC 6749 2.3.1 says. False for a site that takes them as they are.
	bool basic_percent_encoded = true;
	TokenRequestFormat format = TokenRequestFormat::FORM;
	bool pkce = true;
	Params authorization_params; // more parameters of the authorization URL: audience, prompt, ...
	Params token_params;         // more parameters of every token request
	//! Some sites want the scope also when a code is exchanged or a token refreshed. Client credentials always send it.
	bool scope_in_every_request = false;
	//! May a refresh replace the refresh token? Then one is never sent again once it may have arrived: a site can take the second use
	//! for a theft and end the login. False only for a site that is known to keep them; there a refresh is repeated like a read,
	//! and a refused token is sent again by the next call: the reason may be gone.
	bool refresh_tokens_rotate = true;
	//! For a site that rotates: does a complete answer without tokens (5xx, a maintenance page) mean that it did not use the refresh
	//! token? Then the login stays, and the next call sends the token again; the same call never does. The risk: a gateway may
	//! answer 502 or 504 for a site that did act. An answer that is lost or cut off always costs the login.
	bool errors_keep_refresh_token = false;
	//! Error codes of this site besides the registered ones. They appear in messages, so only fixed words belong here.
	std::vector<std::string> error_codes;
	int64_t default_lifetime = 1800; // seconds, for an answer that does not say
};

struct Client {
	std::string id;
	std::string secret; // empty: a public client
	std::string scope;
	//! Instead of a secret: a signed assertion (RFC 7523), made anew for every request because it works once.
	std::function<std::string()> assertion;
};

struct TokenRequest {
	http::Request request;
	std::string authorization;        // the Authorization header, or empty
	std::vector<std::string> secrets; // everything in it that must not appear in a text
};

//! `grant`: grant_type and what belongs to it. Throws std::invalid_argument for a provider or client that cannot work.
TokenRequest MakeTokenRequest(const Provider &provider, const Client &client, const Params &grant);

//! What must be kept between opening the browser and exchanging the code.
struct PendingLogin {
	std::string url; // to open in the browser
	std::string redirect_uri;
	std::string state;
	std::string verifier; // empty without PKCE
};
//! A new `state` and PKCE verifier from the system's random generator.
PendingLogin StartLogin(const Provider &provider, const Client &client, const std::string &redirect_uri);

//! Whose login it is. All of it goes into a hash.
struct LoginParts {
	std::string provider;    // which kind of login
	std::string site;        // the instance, tenant or cloud
	std::string client_id;
	std::string scope;
	std::string login;       // the user: an id the product gives each login, or the client secret if there is no user
	std::string certificate; // fingerprint of the client certificate
};
//! A key for TokenStore and ConnectionPool: a SHA-256 that contains none of the parts.
std::string LoginIdentity(const LoginParts &parts);

} // namespace oauth2
} // namespace datazoo
