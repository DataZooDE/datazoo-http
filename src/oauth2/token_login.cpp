#include "datazoo/oauth2/token_login.hpp"

namespace datazoo {
namespace oauth2 {

TokenLogin::TokenLogin(http::Origin origin_p, std::string identity_p, TokenStore &store_p, Grant &grant_p, Reuse reuse_p)
    : origin(std::move(origin_p)), identity(std::move(identity_p)), store(store_p), grant(grant_p), reuse(reuse_p) {
}
const http::Origin &TokenLogin::For() const {
	return origin;
}
std::string TokenLogin::Authorization(const std::string &rejected, const http::Canceller &canceller) {
	const std::string scheme = "Bearer ";
	const auto token = rejected.compare(0, scheme.size(), scheme) == 0 ? rejected.substr(scheme.size()) : std::string();
	return scheme + store.AccessToken(identity, token, canceller, grant, reuse);
}
std::string TokenLogin::Identity() const {
	return identity;
}

} // namespace oauth2
} // namespace datazoo
