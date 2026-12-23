#pragma once
// What a token endpoint answers, and what may be said about it. No DuckDB, no sockets.
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace datazoo {
namespace oauth2 {

struct TokenAnswer {
	std::string access_token;
	std::string refresh_token; // empty: the answer has none
	std::string scope;         // what was granted, if the answer says so
	int64_t expires_in = 0;    // seconds; 0: the answer does not say
};

//! False if this is not a token answer; `why` then says so without repeating any of it. Strict: a JSON object, each field once, a
//! bearer token of printable ASCII (it becomes a header).
bool ParseTokenAnswer(const std::string &body, TokenAnswer &out, std::string &why);

//! RFC 6749 §5.2, or the parameters of a redirect.
struct OAuthError {
	std::string code;        // only registered codes, else empty: an unknown one may carry anything
	std::string description; // the site's words, without secrets
	int64_t number = 0;      // the first of `error_codes`, which some sites send for finer reasons

	bool Known() const {
		return !code.empty();
	}
	//! "invalid_grant: the token has expired", or "" without a known code
	std::string Text() const;
};

//! `secrets`: what the request contained, so that a site that echoes it does not put it into an error text.
//! `more_codes`: codes of this site besides the registered ones.
OAuthError ParseErrorAnswer(const std::string &body, const std::vector<std::string> &secrets, const std::vector<std::string> &more_codes = {});
OAuthError MakeOAuthError(const std::string &code, const std::string &description, const std::vector<std::string> &secrets);

//! One short line of foreign text. Whatever shares 8 characters in a row with a secret is replaced, in any of its encodings: a site may
//! echo only a part of a token.
std::string CleanText(const std::string &text, const std::vector<std::string> &secrets);

enum class LoginProblem {
	NEEDS_LOGIN, // no refresh token, or the site does not accept it any more: the user must log in again
	LOST,        // the answer to a refresh was lost, and with it perhaps the new refresh token: the user must log in again
	REFUSED,     // the site refuses the client, the scope or the request: the configuration is wrong
	UNAVAILABLE, // no usable answer; the login is as good as before
	CANCELLED,
	DEADLINE
};

//! what() never contains a token, code, secret or verifier.
class LoginError : public std::runtime_error {
public:
	LoginError(LoginProblem problem, const std::string &text, OAuthError error = OAuthError(), int status = 0)
	    : std::runtime_error(text), problem(problem), error(std::move(error)), status(status) {
	}
	bool NeedsLogin() const {
		return problem == LoginProblem::NEEDS_LOGIN || problem == LoginProblem::LOST;
	}

	LoginProblem problem;
	OAuthError error;
	int status; // of the token endpoint's last answer; 0: there was none
};

} // namespace oauth2
} // namespace datazoo
