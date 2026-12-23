#pragma once
// What a request to the loopback listener is. Pure, for tests and fuzzing.
#include <string>

namespace datazoo {
namespace oauth2 {

struct Callback {
	enum Kind {
		MALFORMED,    // 400
		WRONG_PATH,   // 404
		WRONG_METHOD, // 405
		UNRELATED,    // 400: no or another state, or neither code nor error
		CODE,
		REFUSAL
	} kind = MALFORMED;
	std::string code;
	std::string error, description;
};

//! `head`: the request up to and including the empty line. `host`: what the Host header must say, with the port.
Callback ReadCallback(const std::string &head, const std::string &host, const std::string &path, const std::string &state);
//! Of the part after the '?'.
Callback ReadCallbackQuery(const std::string &query, const std::string &state);

} // namespace oauth2
} // namespace datazoo
