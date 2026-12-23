#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "sockets.hpp"

#include <system_error>

namespace datazoo {
namespace oauth2 {

namespace {
#ifdef _WIN32
using Length = int;
int LastError() {
	return WSAGetLastError();
}
bool WouldBlock(int error) {
	return error == WSAEWOULDBLOCK;
}
bool InUse(int error) {
	return error == WSAEADDRINUSE || error == WSAEACCES; // the second one if the other program does not share either
}
bool NoSuchAddress(int error) {
	return error == WSAEADDRNOTAVAIL || error == WSAEAFNOSUPPORT;
}
void StartSockets() {
	static const int started = [] {
		WSADATA data;
		return WSAStartup(MAKEWORD(2, 2), &data);
	}();
	(void)started;
}
Socket::Handle NewSocket(int family) {
	StartSockets();
	return WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}
bool Prepare(Socket::Handle s) {
	u_long on = 1;
	return ioctlsocket(s, FIONBIO, &on) == 0;
}
//! Without it another program could bind the same port and receive the code.
constexpr int kExclusive = SO_EXCLUSIVEADDRUSE;
constexpr int kSendFlags = 0;
constexpr int kNoMoreSending = SD_SEND;
#else
using Length = socklen_t;
int LastError() {
	return errno;
}
bool WouldBlock(int error) {
	return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
}
bool InUse(int error) {
	return error == EADDRINUSE;
}
bool NoSuchAddress(int error) {
	return error == EADDRNOTAVAIL || error == EAFNOSUPPORT || error == EPROTONOSUPPORT;
}
Socket::Handle NewSocket(int family) {
#ifdef SOCK_CLOEXEC
	return socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
	return socket(family, SOCK_STREAM, 0);
#endif
}
bool Prepare(Socket::Handle s) {
#ifdef SO_NOSIGPIPE
	int yes = 1;
	setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
#endif
	return fcntl(s, F_SETFD, FD_CLOEXEC) == 0 && fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK) == 0;
}
//! Only skips the wait after an earlier listener. SO_REUSEPORT, which would let others join, is not set.
constexpr int kExclusive = SO_REUSEADDR;
#ifdef MSG_NOSIGNAL
constexpr int kSendFlags = MSG_NOSIGNAL;
#else
constexpr int kSendFlags = 0;
#endif
constexpr int kNoMoreSending = SHUT_WR;
#endif
} // namespace

void Socket::Close() {
	if (handle != kNone) {
#ifdef _WIN32
		closesocket(handle);
#else
		close(handle);
#endif
		handle = kNone;
	}
}

Socket::Bind Socket::Listen(bool ipv6, int &port, Socket &out, std::string &error) {
	sockaddr_in6 six {};
	six.sin6_family = AF_INET6;
	six.sin6_port = htons(static_cast<uint16_t>(port));
	six.sin6_addr = in6addr_loopback;
	sockaddr_in four {};
	four.sin_family = AF_INET;
	four.sin_port = htons(static_cast<uint16_t>(port));
	four.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	auto address = ipv6 ? reinterpret_cast<sockaddr *>(&six) : reinterpret_cast<sockaddr *>(&four);
	Length length = ipv6 ? sizeof(six) : sizeof(four);

	const int yes = 1;
	auto option = reinterpret_cast<const char *>(&yes);
	out = Socket(NewSocket(ipv6 ? AF_INET6 : AF_INET));
	if (!out || !Prepare(out.handle) || setsockopt(out.handle, SOL_SOCKET, kExclusive, option, sizeof(yes)) != 0 ||
	    (ipv6 && setsockopt(out.handle, IPPROTO_IPV6, IPV6_V6ONLY, option, sizeof(yes)) != 0) || bind(out.handle, address, length) != 0 ||
	    listen(out.handle, 64) != 0 || getsockname(out.handle, address, &length) != 0) {
		const int number = LastError();
		out.Close();
		error = std::system_category().message(number);
		return InUse(number) ? Bind::IN_USE : NoSuchAddress(number) ? Bind::NO_SUCH_ADDRESS : Bind::FAILED;
	}
	port = ntohs(ipv6 ? six.sin6_port : four.sin_port);
	return Bind::OK;
}

Socket Socket::Accept() const {
	Socket client(accept(handle, nullptr, nullptr));
	if (client && !Prepare(client.handle)) {
		client.Close();
	}
	return client;
}

int Socket::Receive(char *data, size_t size) const {
	const auto n = recv(handle, data, static_cast<int>(size), 0);
	if (n > 0) {
		return static_cast<int>(n);
	}
	return n < 0 && WouldBlock(LastError()) ? 0 : -1;
}

void Socket::Send(const char *data, size_t size) const {
	while (size > 0) {
		const auto n = send(handle, data, static_cast<int>(size), kSendFlags);
		if (n <= 0) {
			return;
		}
		data += n;
		size -= static_cast<size_t>(n);
	}
}

void Socket::FinishSending() const {
	shutdown(handle, kNoMoreSending);
}

void Socket::WaitForAny(const std::vector<const Socket *> &sockets, int milliseconds) {
#ifdef _WIN32
	std::vector<WSAPOLLFD> list;
#else
	std::vector<pollfd> list;
#endif
	for (auto socket : sockets) {
		list.push_back({socket->handle, POLLIN, 0});
	}
#ifdef _WIN32
	WSAPoll(list.data(), static_cast<ULONG>(list.size()), milliseconds);
#else
	poll(list.data(), static_cast<nfds_t>(list.size()), milliseconds);
#endif
}

} // namespace oauth2
} // namespace datazoo
