#pragma once
// Threads of this library take no signals: the host's handlers run on the host's threads, and a SIGPIPE raised by a write to a
// closed connection stays with the thread that caused it and ends with it. The host's own SIGPIPEs are not touched.
#include <thread>
#include <utility>

#ifndef _WIN32
#include <csignal>
#endif

namespace datazoo {
namespace http {

// On macOS a SIGPIPE goes to the whole process, so there the sockets are told to raise none (SO_NOSIGPIPE).

//! Throws std::system_error if there is no thread to be had.
template <class F>
std::thread StartWorker(F &&work) {
#ifndef _WIN32
	struct Blocked { // inherited by the new thread, so that there is no moment in which it takes signals
		sigset_t before;
		Blocked() {
			sigset_t all;
			sigfillset(&all);
			pthread_sigmask(SIG_SETMASK, &all, &before);
		}
		~Blocked() {
			pthread_sigmask(SIG_SETMASK, &before, nullptr);
		}
	} blocked;
#endif
	return std::thread(std::forward<F>(work));
}

} // namespace http
} // namespace datazoo
