// Signals and descriptors: POSIX only, all of it.
#ifndef _WIN32
#include "common.hpp"

#include <csignal>
#include <sys/wait.h>

namespace {
std::atomic<int> pipes {0};

//! Counts the SIGPIPEs that a host would have died of.
struct CountPipes {
	struct sigaction before;
	CountPipes() {
		pipes = 0;
		struct sigaction count = {};
		count.sa_handler = [](int) { pipes++; };
		sigaction(SIGPIPE, &count, &before);
	}
	~CountPipes() {
		sigaction(SIGPIPE, &before, nullptr);
	}
};

//! Uploads into a connection that is reset, and closes connections of a peer that is gone.
void BreakPipes() {
	Site s(Tls(), [](Peer &p) {
		SSL_set_quiet_shutdown(p.ssl, 1);
		Asked asked;
		if (p.Next(asked, false) && Contains(asked.line, "GET")) {
			p.Answer(200);
		}
		p.Reset();
	});
	HttplibTransport t(Config());
	for (int i = 0; i < 10; i++) {
		auto upload = Request::Make("POST", ParseUrl(s.Url()));
		upload.body.assign(3000000, 'x');
		Send(*t.Open(upload.origin), upload);
		auto c = t.Open(upload.origin);
		Send(*c, Get(s));
		std::this_thread::sleep_for(milliseconds(5));
		c.reset(); // writes nothing, not even the end of TLS
	}
	Site busy(Tls(), [](Peer &p) { p.Stall(); });
	for (int i = 0; i < 5; i++) { // cut off while it writes
		auto upload = Request::Make("POST", ParseUrl(busy.Url()));
		upload.body.assign(30000000, 'x');
		StopAfter stop(30);
		Send(*t.Open(upload.origin), upload, stop.canceller);
	}
}
} // namespace

TEST_CASE("a broken connection does not raise SIGPIPE in the host", "[http][transport][signals]") {
	CountPipes counting;
	BreakPipes();
	CHECK(pipes == 0);
}

TEST_CASE("the host's own SIGPIPE is not swallowed", "[http][transport][signals]") {
	CountPipes counting;
	SECTION("pending in the calling thread") {
		sigset_t pipe, before, pending;
		sigemptyset(&pipe);
		sigaddset(&pipe, SIGPIPE);
		pthread_sigmask(SIG_BLOCK, &pipe, &before);
		pthread_kill(pthread_self(), SIGPIPE);
		BreakPipes();
		sigpending(&pending);
		CHECK(sigismember(&pending, SIGPIPE) == 1);
		CHECK(pipes == 0);
		pthread_sigmask(SIG_SETMASK, &before, nullptr);
		CHECK(pipes == 1);
	}
	SECTION("sent to the process during a request") {
		Site s(Options(), [](Peer &p) {
			Asked asked;
			p.Next(asked);
			std::this_thread::sleep_for(milliseconds(100));
			kill(getpid(), SIGPIPE);
			std::this_thread::sleep_for(milliseconds(100));
			p.Answer(200);
		});
		CHECK(Once(Config(), Get(s)).Answered());
		CHECK(pipes == 1);
	}
}

TEST_CASE("a cancel never touches a descriptor that is somebody else's by now", "[http][transport][cancel]") {
	Site s(Options(), [](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			if (asked.line.find("/slow") != std::string::npos) {
				std::this_thread::sleep_for(milliseconds(1));
			}
			p.Write("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
			return;
		}
	});
	std::atomic<bool> over {false};
	std::atomic<int> broken {0}, rounds {0};
	std::vector<std::thread> threads;
	for (int i = 0; i < 2; i++) {
		threads.emplace_back([&] { // takes every number that becomes free
			while (!over) {
				int pair[2];
				if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
					continue;
				}
				char c = 'x';
				std::this_thread::sleep_for(std::chrono::microseconds(300));
				if (send(pair[0], &c, 1, 0) != 1 || recv(pair[1], &c, 1, 0) != 1) {
					broken++;
				}
				close(pair[0]);
				close(pair[1]);
				rounds++;
			}
		});
	}
	HttplibTransport t(Config());
	for (int w = 0; w < 4; w++) {
		threads.emplace_back([&, w] {
			for (int i = 0; i < 300; i++) {
				const auto at = steady_clock::now() + std::chrono::microseconds((i * 37 + w * 11) % 3000);
				Canceller c;
				c.stopped = [at] { return steady_clock::now() >= at; };
				auto r = Get(s, i % 2 ? "/slow" : "/");
				t.Open(r.origin)->Send(r, {}, c);
			}
			over = w == 0 ? true : over.load();
		});
	}
	for (auto &th : threads) {
		th.join();
	}
	CHECK(broken == 0);
	CHECK(rounds > 100);
}

#ifndef __SANITIZE_THREAD__ // which allows no threads after a fork
TEST_CASE("a forked child can look up names and send", "[http][resolver][transport]") {
	Site s(Options(), [](Peer &p) {
		Asked asked;
		if (p.Next(asked)) {
			p.Answer(200, "", "ok");
		}
	});
	REQUIRE(Resolver::Shared().Resolve("localhost", {}, steady_clock::now() + std::chrono::seconds(10)).failure == Failure::NONE);
	auto c = Config();
	c.lookup = nullptr;
	HttplibTransport t(c);
	const auto child = fork();
	if (child == 0) {
		alarm(20);
		_exit(Send(*t.Open(Get(s).origin), Get(s)).response.body == "ok" ? 0 : 1);
	}
	int status = -1;
	waitpid(child, &status, 0);
	CHECK(status == 0);
}
#endif

TEST_CASE("descriptors and threads are given back", "[http][transport]") {
	Site s(Tls(), [](Peer &p) {
		Asked asked;
		while (p.Next(asked)) {
			if (Contains(asked.line, "/hang")) {
				p.Stall();
			}
			p.Answer(200);
		}
	});
	HttplibTransport t(Config());
	Send(*t.Open(Get(s).origin), Get(s));
	const int before = dup(0);
	close(before);
	for (int i = 0; i < 20; i++) {
		Send(*t.Open(Get(s).origin), Get(s));
		StopAfter stop(20);
		Send(*t.Open(Get(s).origin), Get(s, "/hang"), stop.canceller);
	}
	std::this_thread::sleep_for(milliseconds(200));
	const int after = dup(0);
	close(after);
	CHECK(after <= before + 22); // the 20 connections the server still holds
}
#endif
