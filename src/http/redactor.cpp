#include "datazoo/http/redactor.hpp"

#include <algorithm>

namespace datazoo {
namespace http {

namespace {
//! JSON allows "\/" for "/", and many serializers write it.
std::string SlashEscaped(const std::string &json) {
	std::string out;
	for (char c : json) {
		if (c == '/') {
			out += '\\';
		}
		out += c;
	}
	return out;
}
} // namespace

void Redactor::Add(const std::string &secret) {
	if (secret.size() < 4) {
		return;
	}
	std::lock_guard<std::mutex> guard(lock);
	secrets.erase(std::remove(secrets.begin(), secrets.end(), secret), secrets.end());
	secrets.push_back(secret);
	if (secrets.size() > capacity) {
		secrets.erase(secrets.begin());
	}
}

std::string Redactor::Redact(std::string text) const {
	std::vector<std::string> forms;
	{
		std::lock_guard<std::mutex> guard(lock);
		for (auto &s : secrets) {
			const auto json = JsonEscape(s);
			for (auto &form : {s, PercentEncode(s), json, SlashEscaped(json), Base64Encode(s)}) {
				forms.push_back(form);
			}
		}
	}
	// longest first: one secret may contain another
	std::sort(forms.begin(), forms.end(), [](const std::string &a, const std::string &b) { return a.size() > b.size(); });
	for (auto &form : forms) {
		for (size_t at = 0; (at = text.find(form, at)) != std::string::npos; at += 3) {
			text.replace(at, form.size(), "***");
		}
	}
	return text;
}

std::string PercentEncode(const std::string &text) {
	static const char hex[] = "0123456789ABCDEF";
	std::string out;
	for (unsigned char c : text) {
		if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.' || c == '~') {
			out += static_cast<char>(c);
		} else {
			out += {'%', hex[c >> 4], hex[c & 15]};
		}
	}
	return out;
}

std::string JsonEscape(const std::string &text) {
	static const char hex[] = "0123456789abcdef";
	std::string out;
	for (unsigned char c : text) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (c < 0x20) {
				out += "\\u00";
				out += {hex[c >> 4], hex[c & 15]};
			} else {
				out += static_cast<char>(c);
			}
		}
	}
	return out;
}

std::string Base64Encode(const std::string &data) {
	static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::string out;
	for (size_t i = 0; i < data.size(); i += 3) {
		const size_t n = std::min<size_t>(3, data.size() - i);
		uint32_t bits = 0;
		for (size_t k = 0; k < 3; k++) {
			bits = bits << 8 | (k < n ? static_cast<unsigned char>(data[i + k]) : 0u);
		}
		for (size_t k = 0; k < 4; k++) {
			out += k <= n ? digits[bits >> (18 - 6 * k) & 63] : '=';
		}
	}
	return out;
}

} // namespace http
} // namespace datazoo
