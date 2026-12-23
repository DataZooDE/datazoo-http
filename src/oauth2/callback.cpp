#include "callback.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <map>

namespace datazoo {
namespace oauth2 {

namespace {
Callback Only(Callback::Kind kind) {
	Callback c;
	c.kind = kind;
	return c;
}

char Lower(char c) {
	return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}
bool SameName(const std::string &a, const std::string &b) {
	return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) { return Lower(x) == Lower(y); });
}

bool Visible(const std::string &s) {
	return !s.empty() && std::all_of(s.begin(), s.end(), [](char c) { return c > ' ' && c <= '~'; });
}

int Hex(char c) {
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

bool Decode(const std::string &text, std::string &out) {
	out.clear();
	for (size_t i = 0; i < text.size(); i++) {
		if (text[i] == '%') {
			if (i + 2 >= text.size() || Hex(text[i + 1]) < 0 || Hex(text[i + 2]) < 0) {
				return false;
			}
			out += static_cast<char>(Hex(text[i + 1]) * 16 + Hex(text[i + 2]));
			i += 2;
		} else {
			out += text[i] == '+' ? ' ' : text[i];
		}
	}
	return true;
}

//! The time tells the length at most.
bool SameSecret(const std::string &given, const std::string &expected) {
	return !expected.empty() && given.size() == expected.size() && CRYPTO_memcmp(given.data(), expected.data(), expected.size()) == 0;
}

//! Name and value without the white space around it. False for a line that is none.
bool ReadHeader(const std::string &line, std::string &name, std::string &value) {
	const auto colon = line.find(':');
	if (colon == std::string::npos) {
		return false;
	}
	name = line.substr(0, colon);
	const auto from = line.find_first_not_of(" \t", colon + 1);
	value = from == std::string::npos ? std::string() : line.substr(from, line.find_last_not_of(" \t") - from + 1);
	return Visible(name) && std::none_of(value.begin(), value.end(), [](char c) {
		return (static_cast<unsigned char>(c) < 0x20 && c != '\t') || c == 0x7f;
	});
}
} // namespace

Callback ReadCallbackQuery(const std::string &query, const std::string &state) {
	std::map<std::string, std::string> found;
	for (size_t start = 0; start <= query.size();) {
		const auto end = std::min(query.find('&', start), query.size());
		const auto pair = query.substr(start, end - start);
		const auto equals = std::min(pair.find('='), pair.size());
		std::string name, value;
		if (!Decode(pair.substr(0, equals), name) || !Decode(pair.substr(std::min(equals + 1, pair.size())), value)) {
			return Only(Callback::MALFORMED);
		}
		for (auto known : {"code", "state", "error", "error_description"}) {
			if (name == known && !found.emplace(name, value).second) {
				return Only(Callback::MALFORMED); // which one would count?
			}
		}
		start = end + 1;
	}
	const auto code = found["code"];
	if (!std::all_of(code.begin(), code.end(), [](char c) { return c >= ' ' && c <= '~'; })) {
		return Only(Callback::MALFORMED);
	}
	if (!SameSecret(found["state"], state) || (code.empty() && found["error"].empty())) {
		return Only(Callback::UNRELATED);
	}
	if (!found["error"].empty()) {
		auto c = Only(Callback::REFUSAL);
		c.error = found["error"];
		c.description = found["error_description"];
		return c;
	}
	auto c = Only(Callback::CODE);
	c.code = code;
	return c;
}

Callback ReadCallback(const std::string &head, const std::string &host, const std::string &path, const std::string &state) {
	std::string method, target;
	int hosts = 0;
	bool first = true, ended = false;
	for (size_t start = 0; start < head.size();) {
		const auto end = head.find("\r\n", start);
		if (end == std::string::npos || ended) {
			return Only(Callback::MALFORMED);
		}
		const auto line = head.substr(start, end - start);
		start = end + 2;
		if (first) {
			first = false;
			const auto one = std::min(line.find(' '), line.size()), two = line.rfind(' ');
			if (two == std::string::npos || two <= one || (line.substr(two) != " HTTP/1.1" && line.substr(two) != " HTTP/1.0")) {
				return Only(Callback::MALFORMED);
			}
			method = line.substr(0, one);
			target = line.substr(one + 1, two - one - 1);
			if (!Visible(method) || !Visible(target) || target[0] != '/' || target.find('#') != std::string::npos) {
				return Only(Callback::MALFORMED);
			}
			continue;
		}
		if (line.empty()) {
			ended = true;
			continue;
		}
		std::string name, value;
		if (!ReadHeader(line, name, value)) {
			return Only(Callback::MALFORMED);
		}
		if (SameName(name, "Host")) {
			hosts++;
			// a foreign name that was made to point here; browsers leave out the port 80
			if (!SameName(value, host) && !SameName(value + ":80", host)) {
				return Only(Callback::MALFORMED);
			}
		}
		if (SameName(name, "Transfer-Encoding") || (SameName(name, "Content-Length") && value != "0")) {
			return Only(Callback::MALFORMED);
		}
	}
	if (!ended || hosts != 1) {
		return Only(Callback::MALFORMED);
	}
	const auto question = std::min(target.find('?'), target.size());
	if (target.compare(0, question, path) != 0) {
		return Only(Callback::WRONG_PATH);
	}
	if (method != "GET") {
		return Only(Callback::WRONG_METHOD);
	}
	return ReadCallbackQuery(target.substr(std::min(question + 1, target.size())), state);
}

} // namespace oauth2
} // namespace datazoo
