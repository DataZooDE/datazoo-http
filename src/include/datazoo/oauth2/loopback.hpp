#pragma once
// The end of a browser login: the redirect to this computer. No thread, no HTTP library.
#include "datazoo/http/transport.hpp"
#include "datazoo/oauth2/provider.hpp"

#include <memory>

namespace datazoo {
namespace oauth2 {

struct Redirect {
	std::string host; // localhost, 127.0.0.1 or [::1]
	int port = 0;     // 0: any free one, for a site that accepts every port
	std::string path;
};
//! http://<loopback>:<port>[/path]. Throws std::invalid_argument for anything else.
Redirect ParseRedirect(const std::string &uri);

//! Waits for the one redirect that carries this login's `state`. Everything else gets a fixed page and changes nothing.
class LoopbackListener {
public:
	struct Limits {
		size_t request_bytes = 65536; // the browser may add cookies of other programs on localhost
		std::chrono::milliseconds connection_time {10000};
		size_t connections = 32; // open at a time; the oldest makes room
	};

	//! Listens at once, so that the browser can be opened afterwards. "localhost" is both 127.0.0.1 and, if this computer has it,
	//! [::1]: on the other one another program could receive the code. Throws std::runtime_error if the port is in use, and never
	//! takes another one.
	explicit LoopbackListener(const std::string &redirect_uri, Limits limits);
	explicit LoopbackListener(const std::string &redirect_uri) : LoopbackListener(redirect_uri, Limits()) {
	}
	~LoopbackListener();
	LoopbackListener(const LoopbackListener &) = delete;
	LoopbackListener &operator=(const LoopbackListener &) = delete;

	//! For StartLogin: as given, with the port filled in if that was 0.
	const std::string &RedirectUri() const;

	//! The authorization code. Once: the listener is closed afterwards. Throws LoginError: REFUSED with the site's reason, CANCELLED or
	//! DEADLINE. `site`: its name, for the message.
	std::string Wait(const PendingLogin &login, const std::string &site, const http::Canceller &canceller);

private:
	struct Sockets;
	std::string redirect_uri;
	Redirect redirect;
	Limits limits;
	std::unique_ptr<Sockets> sockets;
};

//! The same from an address that the user has copied out of a browser on another computer. Throws std::invalid_argument if the address
//! does not belong to this login.
std::string CodeFromAddress(const PendingLogin &login, const std::string &site, const std::string &address);

} // namespace oauth2
} // namespace datazoo
