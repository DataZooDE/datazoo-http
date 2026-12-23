#pragma once
// All platform code of the loopback listener. Non-blocking, never inherited by a child program, never raises SIGPIPE.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace datazoo {
namespace oauth2 {

class Socket {
public:
#ifdef _WIN32
	using Handle = uintptr_t;
#else
	using Handle = int;
#endif
	static constexpr Handle kNone = static_cast<Handle>(-1);

	Socket() = default;
	explicit Socket(Handle handle) : handle(handle) {
	}
	Socket(Socket &&other) noexcept : handle(other.handle) {
		other.handle = kNone;
	}
	Socket &operator=(Socket &&other) noexcept {
		if (this != &other) {
			Close();
			handle = other.handle;
			other.handle = kNone;
		}
		return *this;
	}
	~Socket() {
		Close();
	}
	explicit operator bool() const {
		return handle != kNone;
	}
	void Close();

	enum class Bind { OK, NO_SUCH_ADDRESS, IN_USE, FAILED };
	//! Listens on 127.0.0.1 or ::1, alone. `port` 0 is replaced by the one the system chose. `error` for FAILED.
	static Bind Listen(bool ipv6, int &port, Socket &out, std::string &error);
	//! None if nobody is waiting, or if there is an error.
	Socket Accept() const;
	//! Bytes read; 0: nothing there yet; -1: closed or broken.
	int Receive(char *data, size_t size) const;
	//! What the system takes without waiting.
	void Send(const char *data, size_t size) const;
	void FinishSending() const;
	//! Until one of them has something to read or is closed.
	static void WaitForAny(const std::vector<const Socket *> &sockets, int milliseconds);

private:
	Handle handle = kNone;
};

} // namespace oauth2
} // namespace datazoo
