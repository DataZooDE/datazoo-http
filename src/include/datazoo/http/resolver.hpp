#pragma once
// Name lookups that can be given up. The system's lookup cannot be interrupted, so it runs in a thread that is left behind.
#include "datazoo/http/transport.hpp"

namespace datazoo {
namespace http {

//! Numeric addresses of a host, best first. May block for as long as it likes, on a thread that may be abandoned: it must own
//! everything it uses. Throws std::exception with a text for the user if there is none.
using Lookup = std::function<std::vector<std::string>(const std::string &host)>;

class Resolver {
public:
	//! At most `threads` lookups at a time, abandoned ones included. Requests for the same host share one.
	Resolver(Lookup lookup, size_t threads = 16);

	struct Answer {
		std::vector<std::string> addresses;
		Failure failure = Failure::NONE; // RESOLVE, CANCELLED or DEADLINE
		std::string error;
		bool timed_out = false; // with RESOLVE: see Attempt
	};
	//! Waits until `give_up` at the latest (RESOLVE).
	Answer Resolve(const std::string &host, const Canceller &canceller, TimePoint give_up);

	//! With the system's lookup, for the whole process. A forked child gets its own.
	static Resolver &Shared();

private:
	struct State;
	Lookup lookup;
	size_t threads;
	std::shared_ptr<State> state; // the threads hold it too
};

} // namespace http
} // namespace datazoo
