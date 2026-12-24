#pragma once
// What is asked and what came back. No DuckDB, no sockets.
#include <chrono>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace datazoo {
namespace http {

//! Scheme, host and port: where credentials belong to. Compared exactly.
struct Origin {
	std::string scheme; // "http" or "https"
	std::string host;   // lower case; an IPv6 address keeps its brackets
	int port = 0;

	bool Secure() const {
		return scheme == "https";
	}
	//! scheme://host, with the port only if it is not the scheme's own
	std::string Base() const;
	bool operator==(const Origin &other) const {
		return scheme == other.scheme && host == other.host && port == other.port;
	}
	bool operator!=(const Origin &other) const {
		return !(*this == other);
	}
};

struct Url {
	Origin origin;
	std::string target; // path and query, byte for byte as given; "/" if there is none; no fragment
};

//! Throws std::invalid_argument, never repeating the URL (it may hold a login), for anything but http(s)://host[:port][/...].
Url ParseUrl(const std::string &url);

using HeaderList = std::vector<std::pair<std::string, std::string>>;

//! May the request be sent twice? Said by the caller, never guessed from an answer.
enum class Repeat {
	SAFE,               // reads
	IDEMPOTENT,         // writes with the same result if they are done twice. Like SAFE, but one that is out is waited for, not cancelled
	NOT_PROCESSED_ONLY, // only if the server cannot have acted on it
	NEVER               // authorization codes, refresh tokens, JWT ids
};

struct Response {
	int status = 0;
	HeaderList headers; // names in lower case, in the order they came
	std::string body;
	std::vector<std::string> names; // of the headers, as the site spelled them

	//! All values of a header, joined with ", ". Empty if there is none.
	std::string Header(const std::string &name) const;
};

struct Request {
	std::string method = "GET";
	Origin origin;
	std::string target = "/"; // sent byte for byte
	//! For the Host header, if it is not to be the origin's. Everything else goes by `origin`: the connection, the certificate, the login.
	std::string host;
	HeaderList headers;
	std::string body;
	std::string content_type;
	Repeat repeat = Repeat::NOT_PROCESSED_ONLY;
	size_t max_body_bytes = size_t(64) << 20; // after decompression
	//! For Repeat::NEVER: a kept connection will do. If the site had closed it, that is a failure for the caller like any other; it
	//! must be able to find out what arrived.
	bool pooled = false;
	//! Once a request that is not SAFE is out, its answer is waited for, also by a stopped query. True: it is not, for a request
	//! whose answer nobody needs then, such as a question to a paid model. Sent then says whether the server may have acted.
	bool leave_when_stopped = false;
	bool brief = false;                       // metadata, tokens: see Governor::TryAcquire

	//! Instead of `body`: reads up to `size` bytes at `offset`. By offset, so that a repeated request can start again.
	std::function<size_t(uint64_t offset, char *data, size_t size)> body_source;
	uint64_t body_source_bytes = 0;
	//! With `sink`: status and headers of a 2xx answer, before its first byte and also if none follows. Once for each attempt. False
	//! stops the request, as with `sink`. For a caller that has to know what comes: a range (206) or the whole (200).
	std::function<bool(const Response &head)> on_head;
	//! Instead of Response::body, for a 2xx answer. False stops the request.
	std::function<bool(const char *data, size_t size)> sink;

	//! A GET or HEAD is SAFE, everything else NOT_PROCESSED_ONLY.
	static Request Make(const std::string &method, const Url &url);
};

//! Throws std::invalid_argument for a request that must not go out: control characters or spaces in the target, a method or
//! a header (request splitting), headers the transport owns, an Authorization header (see Authenticator).
void ValidateRequest(const Request &request);
//! No control characters but tabs: nothing that could end the header and begin another.
bool IsHeaderValue(const std::string &value);

} // namespace http
} // namespace datazoo
