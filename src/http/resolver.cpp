#include "datazoo/http/resolver.hpp"

#include "datazoo/http/worker.hpp"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <process.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace datazoo {
namespace http {

namespace {
constexpr std::chrono::milliseconds kAsk {10}; // how often a wait asks whether to stop

int64_t ProcessId() {
#ifdef _WIN32
	return _getpid();
#else
	return getpid();
#endif
}

std::vector<std::string> SystemLookup(const std::string &host, bool numeric) {
#ifdef _WIN32
	static const int started = [] {
		WSADATA data;
		return WSAStartup(MAKEWORD(2, 2), &data);
	}();
	(void)started;
#endif
	addrinfo hints = {};
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = numeric ? AI_NUMERICHOST : AI_ADDRCONFIG;
	addrinfo *found = nullptr;
	const int error = getaddrinfo(host.c_str(), nullptr, &hints, &found);
	if (error != 0) {
#ifdef _WIN32
		throw std::runtime_error("error " + std::to_string(error)); // gai_strerror is not thread-safe there
#else
		throw std::runtime_error(gai_strerror(error));
#endif
	}
	std::vector<std::string> out;
	for (auto a = found; a; a = a->ai_next) {
		char text[NI_MAXHOST];
		if (getnameinfo(a->ai_addr, static_cast<socklen_t>(a->ai_addrlen), text, sizeof(text), nullptr, 0, NI_NUMERICHOST) == 0 &&
		    std::find(out.begin(), out.end(), text) == out.end()) {
			out.push_back(text);
		}
	}
	freeaddrinfo(found);
	return out;
}
} // namespace

struct Resolver::State {
	struct Search {
		bool done = false;
		std::vector<std::string> addresses;
		std::string error;
	};
	std::mutex lock;
	std::condition_variable changed;
	std::map<std::string, std::shared_ptr<Search>> running; // by host; at most `threads`
};

Resolver::Resolver(Lookup lookup_p, size_t threads_p)
    : lookup(std::move(lookup_p)), threads(threads_p), state(std::make_shared<State>()) {
}

Resolver::Answer Resolver::Resolve(const std::string &host, const Canceller &canceller, TimePoint give_up) {
	Answer out;
	try {
		out.addresses = SystemLookup(host, true);
		return out;
	} catch (std::runtime_error &) {
		// a name, then
	}
	const auto fail = [&](Failure failure, const std::string &why) {
		out.failure = failure;
		out.error = "cannot find the host " + host + ": " + why;
		return out;
	};
	std::shared_ptr<State::Search> search;
	std::unique_lock<std::mutex> guard(state->lock);
	while (true) {
		if (!search) {
			auto it = state->running.find(host);
			if (it != state->running.end()) {
				search = it->second;
			} else if (state->running.size() < threads) {
				search = std::make_shared<State::Search>();
				state->running[host] = search;
				try {
					StartWorker([state = state, search, lookup = lookup, host] {
						std::vector<std::string> addresses;
						std::string error;
						try {
							addresses = lookup(host);
							if (addresses.empty()) {
								error = "it has no address";
							}
						} catch (std::exception &e) {
							error = e.what();
						}
						std::lock_guard<std::mutex> finished(state->lock);
						search->addresses = std::move(addresses);
						search->error = std::move(error);
						search->done = true;
						state->running.erase(host);
						state->changed.notify_all();
					}).detach();
				} catch (std::system_error &) {
					state->running.erase(host);
					return fail(Failure::RESOLVE, "no thread for the lookup");
				}
			}
		}
		if (search && search->done) {
			if (search->addresses.empty()) {
				return fail(Failure::RESOLVE, search->error);
			}
			out.addresses = search->addresses;
			return out;
		}
		guard.unlock();
		const bool stopped = canceller.Stopped(); // the caller's code: not under the lock
		guard.lock();
		const auto now = std::chrono::steady_clock::now();
		if (stopped) {
			out.failure = Failure::CANCELLED;
			out.error = "cancelled";
			return out;
		}
		if (now >= canceller.deadline) {
			return fail(Failure::DEADLINE, "no answer in time");
		}
		if (now >= give_up) {
			out.timed_out = true;
			return fail(Failure::RESOLVE, "no answer in time");
		}
		if (!search || !search->done) {
			state->changed.wait_until(guard, std::min({now + kAsk, canceller.deadline, give_up}));
		}
	}
}

Resolver &Resolver::Shared() {
	// Never destroyed, as threads may still be in it when the process ends. A forked child has none of the parent's threads, and
	// perhaps a lock that nobody will release: it starts over.
	struct Owned {
		int64_t process;
		Resolver resolver;
		Owned *parents;
	};
	static std::atomic<Owned *> current {nullptr};
	auto known = current.load();
	while (!known || known->process != ProcessId()) {
		auto fresh = new Owned {ProcessId(), Resolver([](const std::string &host) { return SystemLookup(host, false); }), known};
		if (current.compare_exchange_strong(known, fresh)) {
			return fresh->resolver;
		}
		delete fresh;
	}
	return known->resolver;
}

} // namespace http
} // namespace datazoo
