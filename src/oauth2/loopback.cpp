#include "datazoo/oauth2/loopback.hpp"

#include "callback.hpp"
#include "datazoo/oauth2/token_answer.hpp"
#include "sockets.hpp"

#include <algorithm>
#include <stdexcept>

namespace datazoo {
namespace oauth2 {

namespace {
[[noreturn]] void Refuse(const Callback &callback, const PendingLogin &login, const std::string &site) {
	const auto error = MakeOAuthError(callback.error, callback.description, {login.state, login.verifier});
	throw LoginError(LoginProblem::REFUSED,
	                 (site.empty() ? "the site" : site) + " refused the login (" + (error.Known() ? error.Text() : "an OAuth error") + ")", error);
}
} // namespace

Redirect ParseRedirect(const std::string &uri) {
	const auto bad = std::invalid_argument("the redirect URI must be an http address of this computer (localhost, 127.0.0.1 or [::1]) with a port");
	Redirect out;
	std::string rest;
	for (auto host : {"localhost", "127.0.0.1", "[::1]"}) {
		const auto start = std::string("http://") + host + ":";
		if (uri.compare(0, start.size(), start) == 0) {
			out.host = host;
			rest = uri.substr(start.size());
		}
	}
	const auto slash = std::min(rest.find('/'), rest.size());
	const auto port = rest.substr(0, slash);
	out.path = slash == rest.size() ? "/" : rest.substr(slash);
	if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos ||
	    !std::all_of(out.path.begin(), out.path.end(), [](char c) { return c > ' ' && c <= '~' && c != '?' && c != '#'; })) {
		throw bad;
	}
	out.port = std::stoi(port);
	if (out.port > 65535) {
		throw bad;
	}
	return out;
}

std::string CodeFromAddress(const PendingLogin &login, const std::string &site, const std::string &address) {
	const auto question = address.find('?');
	Callback callback;
	callback.kind = Callback::UNRELATED;
	if (question != std::string::npos) {
		callback = ReadCallbackQuery(address.substr(question + 1, address.find_first_of("# \t\r\n", question) - question - 1), login.state);
	}
	if (callback.kind == Callback::REFUSAL) {
		Refuse(callback, login, site);
	}
	if (callback.kind != Callback::CODE) {
		throw std::invalid_argument("the address does not belong to this login; copy the whole address on which the browser ended");
	}
	return callback.code;
}

struct LoopbackListener::Sockets {};
LoopbackListener::LoopbackListener(const std::string &uri, Limits limits_p) : redirect_uri(uri), redirect(ParseRedirect(uri)), limits(limits_p) {
}
LoopbackListener::~LoopbackListener() = default;
const std::string &LoopbackListener::RedirectUri() const {
	return redirect_uri;
}
std::string LoopbackListener::Wait(const PendingLogin &, const std::string &, const http::Canceller &) {
	return "";
}

} // namespace oauth2
} // namespace datazoo
