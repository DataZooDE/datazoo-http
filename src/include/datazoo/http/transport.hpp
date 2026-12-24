#pragma once
// One attempt on one connection. Retries, waiting and permits are Exchange's.
#include "datazoo/http/request.hpp"

#include <memory>

namespace datazoo {
namespace http {

using TimePoint = std::chrono::steady_clock::time_point;

//! Asked by everything that waits, at least every 10 ms.
struct Canceller {
	std::function<bool()> stopped; // empty: never
	TimePoint deadline = TimePoint::max();

	bool Stopped() const {
		return stopped && stopped();
	}
};

//! Can the server have acted on the request?
enum class Sent { NO, MAYBE, YES };

enum class Failure {
	NONE,
	RESOLVE,
	CONNECT, // also a connection that broke during the TLS handshake
	TLS,     // the handshake failed: one side refused the other, or did not go on in time
	SEND,
	RECEIVE,
	TOO_LARGE, // more than Request::max_body_bytes
	SINK,      // the caller's sink or source gave up
	CANCELLED,
	DEADLINE
};

struct Attempt {
	Response response; // status 0 if there is no answer
	Failure failure = Failure::NONE;
	Sent sent = Sent::NO;
	std::string error;          // for the user; empty without a failure
	bool distrusted = false;    // with Failure::TLS: the site's certificate was refused, which a repeat does not change
	//! Why a RESOLVE, CONNECT, TLS, SEND or RECEIVE ended: true if the time allowed for that step ran out, false if the other side ended it.
	bool timed_out = false;
	bool sink_touched = false;  // bytes went to Request::sink
	bool opened = false;        // a connection was opened for it, or tried to be
	bool reusable = false;      // the connection may take another request
	std::chrono::milliseconds took {0};

	bool Answered() const {
		return failure == Failure::NONE;
	}
};

//! Used by one thread at a time. Its destructor never waits for the peer.
class Connection {
public:
	virtual ~Connection() = default;
	//! Reports failures in the Attempt; does not throw for anything the network does.
	virtual Attempt Send(const Request &request, const HeaderList &extra_headers, const Canceller &canceller) = 0;
};

class Transport {
public:
	virtual ~Transport() = default;
	//! Does not connect yet: that is part of the first Send, where it can be cancelled and reported.
	virtual std::unique_ptr<Connection> Open(const Origin &origin) = 0;
	//! Everything besides the origin that decides who talks to whom and how it is checked (trust store, client certificate,
	//! proxy), as a hash.
	virtual std::string Identity(const Origin &origin) const = 0;
};

} // namespace http
} // namespace datazoo
