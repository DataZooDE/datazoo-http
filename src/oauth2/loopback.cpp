#include "datazoo/oauth2/loopback.hpp"

#include "callback.hpp"
#include "datazoo/oauth2/token_answer.hpp"
#include "sockets.hpp"

#include <algorithm>
#include <deque>
#include <stdexcept>
#include <thread>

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

struct LoopbackListener::Sockets {
	struct Client {
		Socket socket;
		http::TimePoint until;
		std::string received;
	};
	std::vector<Socket> listeners;
	std::deque<Client> clients; // the oldest first
};

LoopbackListener::LoopbackListener(const std::string &uri, Limits limits_p)
    : redirect_uri(uri), redirect(ParseRedirect(uri)), limits(limits_p), sockets(new Sockets()) {
	const bool any_port = redirect.port == 0;
	const bool ipv4 = redirect.host != "[::1]", ipv6 = redirect.host != "127.0.0.1";
	for (int tries = 1;; tries++) {
		int port = redirect.port;
		std::string error;
		auto &listeners = sockets->listeners;
		listeners.clear();
		auto result = Socket::Bind::OK;
		if (ipv4) {
			listeners.emplace_back();
			result = Socket::Listen(false, port, listeners.back(), error);
		}
		if (ipv6 && result == Socket::Bind::OK) {
			Socket socket;
			result = Socket::Listen(true, port, socket, error);
			if (result == Socket::Bind::OK) {
				listeners.push_back(std::move(socket));
			} else if (result == Socket::Bind::NO_SUCH_ADDRESS && ipv4) {
				result = Socket::Bind::OK; // nobody can be reached there
			}
		}
		if (result == Socket::Bind::OK) {
			redirect.port = port;
			break;
		}
		if (any_port && result == Socket::Bind::IN_USE && tries < 20) {
			continue; // free on one address only
		}
		throw std::runtime_error("cannot listen on " + uri + ": " +
		                         (result == Socket::Bind::IN_USE            ? "the port is in use"
		                          : result == Socket::Bind::NO_SUCH_ADDRESS ? "this computer does not have that address"
		                                                                    : error));
	}
	if (any_port) {
		const auto colon = redirect_uri.find(':', std::string("http://").size() + redirect.host.size());
		const auto end = std::min(redirect_uri.find('/', colon), redirect_uri.size());
		redirect_uri.replace(colon + 1, end - colon - 1, std::to_string(redirect.port));
	}
}

LoopbackListener::~LoopbackListener() = default;

const std::string &LoopbackListener::RedirectUri() const {
	return redirect_uri;
}

namespace {
//! Fixed texts only: nothing from the request.
std::string Page(const char *status, const char *text) {
	const auto body = std::string("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Login</title></head><body><p>") + text + "</p></body></html>";
	return std::string("HTTP/1.1 ") + status +
	       "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + std::to_string(body.size()) +
	       "\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
	       "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\r\n" +
	       body;
}

std::string PageFor(Callback::Kind kind) {
	const auto unrelated = "This request does not belong to a login in progress.";
	switch (kind) {
	case Callback::CODE:
		return Page("200 OK", "The login is done. You can close this window.");
	case Callback::REFUSAL:
		return Page("200 OK", "The login was refused. You can close this window; the program that started the login shows the reason.");
	case Callback::WRONG_PATH:
		return Page("404 Not Found", unrelated);
	case Callback::WRONG_METHOD:
		return Page("405 Method Not Allowed\r\nAllow: GET", unrelated);
	default:
		return Page("400 Bad Request", unrelated);
	}
}

void Answer(const Socket &socket, const std::string &page) {
	socket.Send(page.data(), page.size()); // small enough for the socket's buffer
	socket.FinishSending();
	char rest[4096];
	for (int i = 0; i < 16 && socket.Receive(rest, sizeof(rest)) > 0; i++) {
		// closing with unread data would take the answer back
	}
}

enum class Reading { MORE, HEAD, TOO_LARGE, GONE };
Reading Read(const Socket &socket, std::string &received, size_t limit) {
	char buffer[4096];
	while (true) {
		const int n = socket.Receive(buffer, sizeof(buffer));
		if (n <= 0) {
			return n == 0 ? Reading::MORE : Reading::GONE;
		}
		const size_t from = received.size() < 3 ? 0 : received.size() - 3;
		received.append(buffer, static_cast<size_t>(n));
		const auto end = received.find("\r\n\r\n", from);
		if (end != std::string::npos && end + 4 <= limit) {
			received.resize(end + 4);
			return Reading::HEAD;
		}
		if (received.size() > limit) {
			return Reading::TOO_LARGE;
		}
	}
}
} // namespace

std::string LoopbackListener::Wait(const PendingLogin &login, const std::string &site, const http::Canceller &canceller) {
	using Clock = std::chrono::steady_clock;
	if (!sockets) {
		throw std::logic_error("LoopbackListener::Wait can be called once");
	}
	const auto open = std::move(sockets); // closed when this returns
	auto &clients = open->clients;
	const auto host = redirect.host + ":" + std::to_string(redirect.port);
	while (true) {
		if (canceller.Stopped()) {
			throw LoginError(LoginProblem::CANCELLED, "the login was cancelled");
		}
		if (Clock::now() >= canceller.deadline) {
			throw LoginError(LoginProblem::DEADLINE, "no redirect reached " + redirect_uri + " in time");
		}
		std::vector<const Socket *> all;
		for (auto &listener : open->listeners) {
			all.push_back(&listener);
		}
		for (auto &client : clients) {
			all.push_back(&client.socket);
		}
		Socket::WaitForAny(all, 10);

		// No more new ones in a round than there is room for, so that everybody is read at least once before he has to make room.
		bool idle = true;
		size_t accepted = 0;
		for (auto &listener : open->listeners) {
			while (accepted < limits.connections) {
				auto socket = listener.Accept();
				if (!socket) {
					break;
				}
				accepted++;
				idle = false;
				if (clients.size() >= limits.connections) {
					clients.pop_front();
				}
				clients.push_back({std::move(socket), Clock::now() + limits.connection_time, std::string()});
			}
		}
		for (auto it = clients.begin(); it != clients.end();) {
			const auto before = it->received.size();
			const auto reading = Read(it->socket, it->received, limits.request_bytes);
			idle = idle && reading == Reading::MORE && it->received.size() == before;
			if (reading == Reading::MORE && Clock::now() < it->until) {
				++it;
				continue;
			}
			if (reading == Reading::TOO_LARGE) {
				Answer(it->socket, Page("431 Request Header Fields Too Large", "This request is too large."));
			}
			if (reading == Reading::HEAD) {
				const auto callback = ReadCallback(it->received, host, redirect.path, login.state);
				Answer(it->socket, PageFor(callback.kind));
				if (callback.kind == Callback::CODE) {
					return callback.code;
				}
				if (callback.kind == Callback::REFUSAL) {
					Refuse(callback, login, site);
				}
			}
			it = clients.erase(it);
		}
		if (idle) { // also if there is something that cannot be taken, for want of descriptors
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	}
}

} // namespace oauth2
} // namespace datazoo
