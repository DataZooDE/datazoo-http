#include "datazoo/oauth2/token_answer.hpp"

#include "datazoo/http/redactor.hpp"
#include "json.hpp"

#include <algorithm>

namespace datazoo {
namespace oauth2 {

namespace {
constexpr int64_t kLongestLifetime = int64_t(10) * 365 * 86400;
constexpr size_t kLongestText = 200;

//! From RFC 6749, 8628 (device login), 8707 and OpenID Connect.
const char *const kErrorCodes[] = {"invalid_request",
                                   "invalid_client",
                                   "invalid_grant",
                                   "unauthorized_client",
                                   "unsupported_grant_type",
                                   "invalid_scope",
                                   "access_denied",
                                   "unsupported_response_type",
                                   "server_error",
                                   "temporarily_unavailable",
                                   "authorization_pending",
                                   "slow_down",
                                   "expired_token",
                                   "invalid_target",
                                   "interaction_required",
                                   "login_required",
                                   "consent_required",
                                   "account_selection_required"};

std::string Lower(std::string s) {
	for (auto &c : s) {
		c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
	}
	return s;
}

std::string Text(const JsonFields &fields, const char *name) {
	const auto it = fields.find(name);
	return it != fields.end() && it->second.kind == JsonField::STRING ? it->second.text : std::string();
}

bool Printable(const std::string &s, char from) {
	return std::all_of(s.begin(), s.end(), [from](char c) { return c >= from && c <= '~'; });
}

int64_t Lifetime(const JsonFields &fields) {
	const auto it = fields.find("expires_in");
	if (it == fields.end()) {
		return 0;
	}
	double seconds = 0;
	if (it->second.kind == JsonField::NUMBER) {
		seconds = it->second.number;
	} else if (it->second.kind == JsonField::STRING) {
		for (char c : it->second.text) {
			if (c < '0' || c > '9') {
				return 0;
			}
			seconds = seconds * 10 + (c - '0');
		}
	}
	if (!(seconds >= 1)) {
		return 0;
	}
	return seconds >= static_cast<double>(kLongestLifetime) ? kLongestLifetime : static_cast<int64_t>(seconds);
}
} // namespace

bool ParseTokenAnswer(const std::string &body, TokenAnswer &out, std::string &why) {
	out = TokenAnswer();
	why.clear();
	JsonFields fields;
	if (!ReadJsonObject(body, fields)) {
		why = "it is not a JSON object";
		return false;
	}
	const auto access = Text(fields, "access_token"), refresh = Text(fields, "refresh_token");
	if (access.empty()) {
		why = "it has no access_token";
		return false;
	}
	if (!Printable(access, '!') || !Printable(refresh, ' ')) {
		why = "its token contains characters that a token cannot have";
		return false;
	}
	if (fields.count("token_type") && Lower(Text(fields, "token_type")) != "bearer") {
		why = "its token_type is not Bearer";
		return false;
	}
	out.access_token = access;
	out.refresh_token = refresh;
	out.scope = Text(fields, "scope");
	out.expires_in = Lifetime(fields);
	return true;
}

std::string OAuthError::Text() const {
	return code.empty() || description.empty() ? code : code + ": " + description;
}

OAuthError MakeOAuthError(const std::string &code, const std::string &description, const std::vector<std::string> &secrets) {
	OAuthError out;
	if (std::find(std::begin(kErrorCodes), std::end(kErrorCodes), code) != std::end(kErrorCodes)) {
		out.code = code;
		out.description = CleanText(description, secrets);
	}
	return out;
}

OAuthError ParseErrorAnswer(const std::string &body, const std::vector<std::string> &secrets, const std::vector<std::string> &more_codes) {
	JsonFields fields;
	ReadJsonObject(body, fields);
	const auto code = Text(fields, "error"), description = Text(fields, "error_description");
	auto out = MakeOAuthError(code, description, secrets);
	if (!out.Known() && std::find(more_codes.begin(), more_codes.end(), code) != more_codes.end()) {
		out.code = code;
		out.description = CleanText(description, secrets);
	}
	const auto numbers = fields.find("error_codes");
	if (numbers != fields.end() && numbers->second.number >= 1 && numbers->second.number < 1e15) {
		out.number = static_cast<int64_t>(numbers->second.number);
	}
	return out;
}

std::string CleanText(const std::string &text_p, const std::vector<std::string> &secrets) {
	constexpr size_t kPart = 8;
	const auto text = text_p.substr(0, 1000);
	const auto lower = Lower(text); // percent-encoding may be in either case
	std::vector<bool> hidden(text.size(), false);
	for (auto &secret : secrets) {
		if (secret.empty()) {
			continue;
		}
		for (auto form : {secret, http::PercentEncode(secret), http::JsonEscape(secret), http::Base64Encode(secret)}) {
			form = Lower(std::move(form));
			const auto part = std::min(kPart, form.size());
			for (size_t at = 0; at + part <= lower.size(); at++) {
				if (form.find(lower.c_str() + at, 0, part) != std::string::npos) {
					std::fill_n(hidden.begin() + static_cast<std::ptrdiff_t>(at), part, true);
				}
			}
		}
	}
	std::string out;
	for (size_t i = 0; i < text.size(); i++) {
		if (hidden[i]) {
			out += i > 0 && hidden[i - 1] ? "" : "***";
		} else {
			const bool control = static_cast<unsigned char>(text[i]) < 0x20 || text[i] == 0x7f;
			if (!control || out.empty() || out.back() != ' ') {
				out += control ? ' ' : text[i];
			}
		}
	}
	if (out.size() > kLongestText) {
		auto end = kLongestText;
		while (end > 0 && (static_cast<unsigned char>(out[end]) & 0xC0) == 0x80) {
			end--;
		}
		out = out.substr(0, end) + "...";
	}
	return out;
}

} // namespace oauth2
} // namespace datazoo
