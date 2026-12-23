#include "datazoo/oauth2/provider.hpp"

#include "datazoo/http/redactor.hpp"
#include "datazoo/oauth2/oauth2_types.hpp"
#include "datazoo/oauth2/oauth2_url_pure.hpp"

#include <openssl/sha.h>

#include <set>
#include <stdexcept>

namespace datazoo {
namespace oauth2 {

namespace {
bool OnThisMachine(const http::Origin &origin) {
	auto &h = origin.host;
	return h == "localhost" || h == "[::1]" || (h.compare(0, 4, "127.") == 0 && h.find_first_not_of("0123456789.") == std::string::npos);
}

http::Url Endpoint(const std::string &url, const char *what) {
	http::Url out;
	try {
		out = http::ParseUrl(url);
	} catch (std::invalid_argument &e) {
		throw std::invalid_argument(std::string(what) + ": " + e.what());
	}
	if (!out.origin.Secure() && !OnThisMachine(out.origin)) {
		throw std::invalid_argument(std::string(what) + ": it must start with https://");
	}
	return out;
}

void CheckNames(const Params &params) {
	std::set<std::string> names;
	for (auto &p : params) {
		if (!names.insert(p.first).second) {
			throw std::invalid_argument("the OAuth parameter " + p.first + " is set twice");
		}
	}
}

bool Has(const Params &params, const std::string &name) {
	for (auto &p : params) {
		if (p.first == name) {
			return true;
		}
	}
	return false;
}

std::string Form(const Params &params) {
	std::string out;
	for (auto &p : params) {
		out += (out.empty() ? "" : "&") + http::PercentEncode(p.first) + "=" + http::PercentEncode(p.second);
	}
	return out;
}

std::string Json(const Params &params) {
	std::string out;
	for (auto &p : params) {
		out += (out.empty() ? "{\"" : ",\"") + http::JsonEscape(p.first) + "\":\"" + http::JsonEscape(p.second) + "\"";
	}
	return out + "}";
}

void NeedsId(const Client &client) {
	if (client.id.empty()) {
		throw std::invalid_argument("the OAuth client has no client id");
	}
}
} // namespace

TokenRequest MakeTokenRequest(const Provider &provider, const Client &client, const Params &grant) {
	const bool absent = provider.client_authentication == ClientAuthentication::ABSENT;
	if (!absent) {
		NeedsId(client);
	}
	if ((absent || provider.client_authentication == ClientAuthentication::NONE) && !client.secret.empty()) {
		throw std::invalid_argument("this provider takes no client secret");
	}
	TokenRequest out;
	auto params = grant;
	for (auto &p : grant) {
		for (auto secret : {"code", "code_verifier", "refresh_token", "assertion", "subject_token", "actor_token", "device_code", "password"}) {
			if (p.first == secret) {
				out.secrets.push_back(p.second);
			}
		}
	}
	if (provider.scope_in_every_request && !client.scope.empty() && !Has(params, "scope")) {
		params.emplace_back("scope", client.scope);
	}
	if (client.assertion) {
		params.emplace_back("client_id", client.id);
		params.emplace_back("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
		params.emplace_back("client_assertion", client.assertion());
		out.secrets.push_back(params.back().second);
	} else if (provider.client_authentication == ClientAuthentication::BASIC && !client.secret.empty()) {
		const bool encode = provider.basic_percent_encoded;
		const auto pair = http::Base64Encode((encode ? http::PercentEncode(client.id) : client.id) + ":" +
		                                     (encode ? http::PercentEncode(client.secret) : client.secret));
		out.authorization = "Basic " + pair;
		out.secrets.push_back(pair);
	} else if (!absent) {
		params.emplace_back("client_id", client.id);
		if (!client.secret.empty()) {
			params.emplace_back("client_secret", client.secret);
		}
	}
	if (!client.secret.empty()) {
		out.secrets.push_back(client.secret);
	}
	params.insert(params.end(), provider.token_params.begin(), provider.token_params.end());
	CheckNames(params);

	const bool json = provider.format == TokenRequestFormat::JSON;
	auto &r = out.request;
	r = http::Request::Make("POST", Endpoint(provider.token_url, "the token endpoint"));
	r.headers = {{"Accept", "application/json"}};
	r.content_type = json ? "application/json" : "application/x-www-form-urlencoded";
	r.body = json ? Json(params) : Form(params);
	r.repeat = http::Repeat::NEVER;
	r.max_body_bytes = size_t(1) << 20;
	r.brief = true;
	return out;
}

PendingLogin StartLogin(const Provider &provider, const Client &client, const std::string &redirect_uri) {
	NeedsId(client);
	Endpoint(provider.authorization_url, "the authorization endpoint");
	PendingLogin out;
	out.redirect_uri = redirect_uri;
	out.state = erpl_web::GenerateSecureRandomToken(24);
	Params params = {{"response_type", "code"}, {"client_id", client.id}, {"redirect_uri", redirect_uri}, {"state", out.state}};
	if (!client.scope.empty()) {
		params.emplace_back("scope", client.scope);
	}
	if (provider.pkce) {
		out.verifier = erpl_web::GenerateSecureRandomToken(96);
		params.emplace_back("code_challenge", erpl_web::OAuth2Utils::GenerateCodeChallengeS256(out.verifier));
		params.emplace_back("code_challenge_method", "S256");
	}
	params.insert(params.end(), provider.authorization_params.begin(), provider.authorization_params.end());
	CheckNames(params);
	const auto url = provider.authorization_url.substr(0, provider.authorization_url.find('#'));
	out.url = url + (url.find('?') == std::string::npos ? "?" : "&") + Form(params);
	return out;
}

std::string LoginIdentity(const LoginParts &parts) {
	std::string text = "login";
	for (auto part : {&parts.provider, &parts.site, &parts.client_id, &parts.scope, &parts.login, &parts.certificate}) {
		text += ":" + std::to_string(part->size()) + ":" + *part;
	}
	unsigned char digest[SHA256_DIGEST_LENGTH];
	SHA256(reinterpret_cast<const unsigned char *>(text.data()), text.size(), digest);
	static const char hex[] = "0123456789abcdef";
	std::string out;
	for (auto byte : digest) {
		out += {hex[byte >> 4], hex[byte & 15]};
	}
	return out;
}

} // namespace oauth2
} // namespace datazoo
