#include "datazoo/http/request.hpp"

#include <algorithm>
#include <stdexcept>

namespace datazoo {
namespace http {

namespace {
bool IsControl(unsigned char c) {
	return c < 0x20 || c == 0x7f;
}

char LowerChar(char c) { // not std::tolower: it depends on the locale
	return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string Lower(std::string s) {
	std::transform(s.begin(), s.end(), s.begin(), LowerChar);
	return s;
}

//! RFC 9110 token: what a method and a header name may consist of.
bool IsToken(const std::string &s) {
	return !s.empty() && std::all_of(s.begin(), s.end(), [](unsigned char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		       std::string("!#$%&'*+-.^_`|~").find(static_cast<char>(c)) != std::string::npos;
	});
}

[[noreturn]] void BadUrl(const char *why) {
	throw std::invalid_argument(std::string("invalid URL: ") + why);
}
} // namespace

bool IsHeaderValue(const std::string &s) {
	return std::none_of(s.begin(), s.end(), [](unsigned char c) { return IsControl(c) && c != '\t'; });
}

std::string Origin::Base() const {
	auto base = scheme + "://" + host;
	return port == (Secure() ? 443 : 80) ? base : base + ":" + std::to_string(port);
}

Url ParseUrl(const std::string &url) {
	Url out;
	const auto scheme_end = url.find("://");
	if (scheme_end == std::string::npos) {
		BadUrl("it must start with https://");
	}
	out.origin.scheme = Lower(url.substr(0, scheme_end));
	if (out.origin.scheme != "https" && out.origin.scheme != "http") {
		BadUrl("it must start with https://");
	}
	const auto start = scheme_end + 3;
	const auto end = std::min(url.find_first_of("/?#", start), url.size());
	auto authority = url.substr(start, end - start);
	if (authority.find('@') != std::string::npos) {
		BadUrl("it must not contain a user name or password");
	}
	std::string port;
	bool has_port = false;
	if (!authority.empty() && authority[0] == '[') {
		const auto close = authority.find(']');
		if (close == std::string::npos ||
		    authority.find_first_not_of("0123456789abcdefABCDEF:.", 1) != close || close == 1) {
			BadUrl("the IPv6 address is not valid");
		}
		out.origin.host = Lower(authority.substr(0, close + 1));
		if (close + 1 < authority.size()) {
			if (authority[close + 1] != ':') {
				BadUrl("the host is not valid");
			}
			has_port = true;
			port = authority.substr(close + 2);
		}
	} else {
		const auto colon = authority.find(':');
		has_port = colon != std::string::npos;
		port = has_port ? authority.substr(colon + 1) : "";
		out.origin.host = Lower(authority.substr(0, colon));
		if (out.origin.host.empty()) {
			BadUrl("it has no host");
		}
		for (char c : out.origin.host) {
			if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) {
				BadUrl("the host contains a character that is not allowed");
			}
		}
	}
	out.origin.port = out.origin.Secure() ? 443 : 80;
	if (has_port) {
		if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos ||
		    std::stoi(port) < 1 || std::stoi(port) > 65535) {
			BadUrl("the port must be a number from 1 to 65535");
		}
		out.origin.port = std::stoi(port);
	}
	out.target = url.substr(end, std::min(url.find('#', end), url.size()) - end);
	if (out.target.empty() || out.target[0] != '/') {
		out.target.insert(out.target.begin(), '/');
	}
	return out;
}

Request Request::Make(const std::string &method, const Url &url) {
	Request r;
	r.method = method;
	r.origin = url.origin;
	r.target = url.target;
	r.repeat = method == "GET" || method == "HEAD" ? Repeat::SAFE : Repeat::NOT_PROCESSED_ONLY;
	return r;
}

void ValidateRequest(const Request &r) {
	if (!IsToken(r.method)) {
		throw std::invalid_argument("invalid HTTP method");
	}
	if (r.origin.host.empty() || r.origin.port < 1) {
		throw std::invalid_argument("the request has no host");
	}
	if (r.target.empty() || r.target[0] != '/' || std::any_of(r.target.begin(), r.target.end(), [](unsigned char c) {
		    return IsControl(c) || c == ' ';
	    })) {
		throw std::invalid_argument("the path of the request is empty or contains spaces or control characters");
	}
	if (r.host.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-._:[]") != std::string::npos) {
		throw std::invalid_argument("the Host header contains a character that is not allowed");
	}
	if (!IsHeaderValue(r.content_type)) {
		throw std::invalid_argument("the content type contains control characters");
	}
	for (auto &h : r.headers) {
		if (!IsToken(h.first)) {
			throw std::invalid_argument("invalid HTTP header name");
		}
		if (!IsHeaderValue(h.second)) {
			throw std::invalid_argument("the HTTP header " + h.first + " contains control characters");
		}
		const auto name = Lower(h.first);
		for (auto owned : {"host", "content-length", "transfer-encoding", "connection", "authorization", "proxy-authorization"}) {
			if (name == owned) {
				throw std::invalid_argument("the HTTP header " + h.first + " cannot be set by hand");
			}
		}
	}
}

std::string Response::Header(const std::string &name) const {
	const auto wanted = Lower(name);
	std::string out;
	bool found = false;
	for (auto &h : headers) {
		if (h.first == wanted) {
			out += (found ? ", " : "") + h.second;
			found = true;
		}
	}
	return out;
}

} // namespace http
} // namespace datazoo
