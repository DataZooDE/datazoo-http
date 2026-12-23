// The loopback listener on real sockets.
#include "datazoo/oauth2/loopback.hpp"
#include "datazoo/oauth2/token_answer.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <functional>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace datazoo::oauth2;
using datazoo::http::Canceller;
using std::chrono::milliseconds;
using std::chrono::seconds;

namespace {
int64_t Now() {
	return std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

struct Address {
	sockaddr_storage storage {};
	socklen_t size;
	Address(bool ipv6, int port) {
		if (ipv6) {
			auto a = reinterpret_cast<sockaddr_in6 *>(&storage);
			a->sin6_family = AF_INET6;
			a->sin6_port = htons(static_cast<uint16_t>(port));
			a->sin6_addr = in6addr_loopback;
			size = sizeof(sockaddr_in6);
		} else {
			auto a = reinterpret_cast<sockaddr_in *>(&storage);
			a->sin_family = AF_INET;
			a->sin_port = htons(static_cast<uint16_t>(port));
			a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			size = sizeof(sockaddr_in);
		}
	}
	sockaddr *Get() {
		return reinterpret_cast<sockaddr *>(&storage);
	}
};

#ifdef _WIN32
const int kStarted = [] {
	WSADATA data;
	return WSAStartup(MAKEWORD(2, 2), &data);
}();
#endif

//! A browser, or something that is none.
class Peer {
public:
	explicit Peer(bool ipv6 = false) : fd(socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)), ipv6(ipv6) {
#ifdef _WIN32
		DWORD wait = 5000;
#else
		timeval wait {5, 0};
#endif
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&wait), sizeof(wait));
	}
	~Peer() {
		Close();
	}
	bool Connect(int port) {
		Address a(ipv6, port);
		return connect(fd, a.Get(), a.size) == 0;
	}
	bool Listen(int port) {
		Address a(ipv6, port);
		return bind(fd, a.Get(), a.size) == 0 && listen(fd, 1) == 0;
	}
	int Port() {
		Address a(ipv6, 0);
		getsockname(fd, a.Get(), &a.size);
		return ntohs(reinterpret_cast<sockaddr_in *>(&a.storage)->sin_port); // at the same place for IPv6
	}
	void Send(const std::string &text) {
#ifdef MSG_NOSIGNAL
		const int flags = MSG_NOSIGNAL;
#else
		const int flags = 0;
#endif
		for (size_t sent = 0; sent < text.size();) {
			const auto n = send(fd, text.data() + sent, static_cast<int>(text.size() - sent), flags);
			if (n <= 0) {
				return;
			}
			sent += static_cast<size_t>(n);
		}
	}
	//! Until the other side closes.
	std::string Receive() {
		std::string out;
		char buffer[4096];
		while (true) {
			const auto n = recv(fd, buffer, sizeof(buffer), 0);
			if (n <= 0) {
				return out;
			}
			out.append(buffer, static_cast<size_t>(n));
		}
	}
	void Close() {
		if (open) {
#ifdef _WIN32
			closesocket(fd);
#else
			close(fd);
#endif
			open = false;
		}
	}

private:
#ifdef _WIN32
	SOCKET fd;
#else
	int fd;
#endif
	bool ipv6;
	bool open = true;
};

struct Waiting {
	LoopbackListener listener;
	PendingLogin login;
	Canceller canceller;
	std::string code, error;
	LoginProblem problem = LoginProblem::UNAVAILABLE;
	std::atomic<bool> done {false};
	std::thread thread;

	explicit Waiting(const std::string &uri = "http://localhost:0/cb", LoopbackListener::Limits limits = LoopbackListener::Limits())
	    : listener(uri, limits) {
		login.state = "the-state";
		login.verifier = "the-verifier";
		canceller.deadline = std::chrono::steady_clock::now() + seconds(20);
	}
	~Waiting() {
		if (thread.joinable()) {
			thread.join();
		}
	}
	int Port() const {
		return ParseRedirect(listener.RedirectUri()).port;
	}
	void Start() {
		thread = std::thread([this] {
			try {
				code = listener.Wait(login, "Example", canceller);
			} catch (LoginError &e) {
				error = e.what();
				problem = e.problem;
			}
			done = true;
		});
	}
	void Join() {
		thread.join();
	}
	std::string Request(const std::string &target, const std::string &method = "GET") const {
		return method + " " + target + " HTTP/1.1\r\nHost: " + ParseRedirect(listener.RedirectUri()).host + ":" + std::to_string(Port()) + "\r\n\r\n";
	}
	std::string Ask(const std::string &request, bool ipv6 = false) const {
		Peer peer(ipv6);
		REQUIRE(peer.Connect(Port()));
		peer.Send(request);
		return peer.Receive();
	}
};
const std::string kGood = "/cb?code=the-code&state=the-state";

bool HasIpv6() {
	return Peer(true).Listen(0);
}
} // namespace

TEST_CASE("the listener returns the code of its redirect", "[oauth2][loopback]") {
	for (int ipv6 = 0; ipv6 <= (HasIpv6() ? 1 : 0); ipv6++) {
		Waiting w;
		CHECK(w.listener.RedirectUri() == "http://localhost:" + std::to_string(w.Port()) + "/cb");
		w.Start();
		const auto page = w.Ask(w.Request(kGood), ipv6 == 1);
		w.Join();
		CHECK(w.code == "the-code");
		CHECK(page.find("HTTP/1.1 200 OK\r\n") == 0);
		for (auto header : {"\r\nConnection: close\r\n", "\r\nCache-Control: no-store\r\n", "\r\nReferrer-Policy: no-referrer\r\n",
		                    "\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n", "\r\nX-Content-Type-Options: nosniff\r\n"}) {
			CHECK(page.find(header) != std::string::npos);
		}
		CHECK(page.find("the-") == std::string::npos);
		CHECK_FALSE(Peer(ipv6 == 1).Connect(w.Port())); // closed after the one redirect
		CHECK_THROWS_AS(w.listener.Wait(w.login, "Example", w.canceller), std::logic_error);
	}
}

TEST_CASE("a redirect that comes before the wait is not lost", "[oauth2][loopback]") {
	Waiting w;
	Peer peer;
	REQUIRE(peer.Connect(w.Port()));
	peer.Send(w.Request(kGood));
	w.Start();
	CHECK(peer.Receive().find("200 OK") != std::string::npos);
	w.Join();
	CHECK(w.code == "the-code");
}

TEST_CASE("foreign and wrong requests do not end the wait and learn nothing", "[oauth2][loopback]") {
	Waiting w;
	w.Start();
	struct Wrong {
		std::string request, status;
	};
	std::vector<Wrong> wrong = {{w.Request("/cb?code=EVIL&state=EVIL"), "400"},
	                            {w.Request("/cb?error=EVIL&error_description=<script>EVIL</script>&state=EVIL"), "400"},
	                            {w.Request("/favicon.ico"), "404"},
	                            {w.Request("/EVIL?code=the-code&state=the-state"), "404"},
	                            {w.Request(kGood, "POST"), "405"},
	                            {w.Request(kGood, "HEAD"), "405"},
	                            {"EVIL\r\n\r\n", "400"},
	                            {"GET " + kGood + " HTTP/1.1\r\nHost: evil.example.com\r\n\r\n", "400"}};
	for (auto &r : wrong) {
		INFO(r.request);
		const auto page = w.Ask(r.request);
		CHECK(page.find("HTTP/1.1 " + r.status) == 0);
		CHECK(page.find("EVIL") == std::string::npos);
		CHECK(page.find("the-") == std::string::npos);
		CHECK_FALSE(w.done);
	}
	w.Ask(w.Request(kGood));
	w.Join();
	CHECK(w.code == "the-code");
}

TEST_CASE("the user's refusal ends the wait with the site's reason", "[oauth2][loopback]") {
	for (auto &r : {std::make_pair("access_denied", "access_denied: no <b> ***"), std::make_pair("EVIL", "an OAuth error")}) {
		Waiting w;
		w.Start();
		const auto page = w.Ask(w.Request(std::string("/cb?error=") + r.first + "&error_description=no+%3Cb%3E+the-state&state=the-state"));
		w.Join();
		CHECK(w.problem == LoginProblem::REFUSED);
		CHECK(w.error == std::string("Example refused the login (") + r.second + ")");
		CHECK(page.find("200 OK") != std::string::npos);
		CHECK(page.find("<b>") == std::string::npos);
	}
}

TEST_CASE("silent and slow clients do not hold up the real one", "[oauth2][loopback]") {
	Waiting w;
	std::vector<std::unique_ptr<Peer>> silent;
	for (int i = 0; i < 100; i++) { // more than are kept open
		silent.emplace_back(new Peer());
		REQUIRE(silent.back()->Connect(w.Port()));
		if (i % 2) {
			silent.back()->Send("GET /cb?co");
		}
		if (i == 20) {
			w.Start();
		}
	}
	const auto start = Now();
	CHECK(w.Ask(w.Request(kGood)).find("200 OK") != std::string::npos);
	w.Join();
	CHECK(w.code == "the-code");
	CHECK(Now() - start < 5000); // a connection may take 10 s
}

TEST_CASE("a request may arrive in pieces, but not without end", "[oauth2][loopback]") {
	LoopbackListener::Limits limits;
	limits.connection_time = milliseconds(300);
	limits.request_bytes = 2000;
	Waiting w("http://127.0.0.1:0/cb", limits);
	w.Start();

	Peer slow;
	REQUIRE(slow.Connect(w.Port()));
	for (int i = 0; i < 100; i++) { // every byte in time, the whole not
		slow.Send("G");
		std::this_thread::sleep_for(milliseconds(10));
	}
	const auto sent = Now(); // at least a second after the connection's time was over
	CHECK(slow.Receive().empty());
	CHECK(Now() - sent < 1000);

	const auto large = w.Ask("GET /cb HTTP/1.1\r\nCookie: " + std::string(5000, 'x'));
	CHECK((large.empty() || large.find("HTTP/1.1 431") == 0)); // the rest of the request may cut the answer off
	CHECK_FALSE(w.done);

	Peer pieces;
	REQUIRE(pieces.Connect(w.Port()));
	const auto request = w.Request(kGood);
	for (size_t i = 0; i < request.size(); i += 20) {
		pieces.Send(request.substr(i, 20));
		std::this_thread::sleep_for(milliseconds(5));
	}
	CHECK(pieces.Receive().find("200 OK") != std::string::npos);
	w.Join();
	CHECK(w.code == "the-code");
}

TEST_CASE("clients that go away do no harm", "[oauth2][loopback]") {
	Waiting w;
	w.Start();
	for (int i = 0; i < 50; i++) {
		Peer peer;
		REQUIRE(peer.Connect(w.Port()));
		peer.Send(i % 2 ? w.Request("/other") : "GET");
		peer.Close(); // an unread answer: the next write meets a reset connection
	}
	w.Ask(w.Request(kGood));
	w.Join();
	CHECK(w.code == "the-code");
}

TEST_CASE("the wait can be cancelled and has a deadline", "[oauth2][loopback]") {
	Waiting w;
	std::atomic<bool> stop {false};
	w.canceller.stopped = [&] { return stop.load(); };
	w.Start();
	Peer silent;
	silent.Connect(w.Port());
	std::this_thread::sleep_for(milliseconds(50));
	CHECK_FALSE(w.done);
	auto start = Now();
	stop = true;
	w.Join();
	CHECK(Now() - start < 2000);
	CHECK(w.problem == LoginProblem::CANCELLED);

	Waiting late;
	start = Now();
	late.canceller.deadline = std::chrono::steady_clock::now() + milliseconds(100);
	late.Start();
	late.Join();
	CHECK(late.problem == LoginProblem::DEADLINE);
	CHECK(late.error == "no redirect reached " + late.listener.RedirectUri() + " in time");
	CHECK(Now() - start >= 99);
	CHECK(Now() - start < 5000);
}

TEST_CASE("a port somebody else has is an error, on either address", "[oauth2][loopback]") {
	for (int ipv6 = 0; ipv6 <= (HasIpv6() ? 1 : 0); ipv6++) {
		Peer other(ipv6 == 1);
		REQUIRE(other.Listen(0));
		const auto uri = "http://localhost:" + std::to_string(other.Port()) + "/cb";
		try {
			LoopbackListener listener(uri);
			FAIL("no exception");
		} catch (std::runtime_error &e) {
			CHECK(e.what() == "cannot listen on " + uri + ": the port is in use");
		}
	}
	// and nobody can join later
	LoopbackListener listener("http://localhost:0/");
	const auto port = ParseRedirect(listener.RedirectUri()).port;
	CHECK_FALSE(Peer().Listen(port));
	CHECK_THROWS_AS(LoopbackListener(listener.RedirectUri()), std::runtime_error);
	if (HasIpv6()) {
		CHECK_FALSE(Peer(true).Listen(port));
	}
}

TEST_CASE("the port is free again at once, and an address is used as it is written", "[oauth2][loopback]") {
	std::string uri = "http://127.0.0.1:0";
	{
		Waiting w(uri);
		uri = w.listener.RedirectUri();
		CHECK(uri == "http://127.0.0.1:" + std::to_string(w.Port())); // no slash that was not registered
		w.Start();
		w.Ask(w.Request("/?code=the-code&state=the-state"));
		w.Join();
		CHECK(w.code == "the-code");
	}
	LoopbackListener again(uri);
	CHECK(again.RedirectUri() == uri);
	if (HasIpv6()) {
		CHECK_FALSE(Peer(true).Connect(ParseRedirect(uri).port)); // 127.0.0.1 is only that
	}
}
