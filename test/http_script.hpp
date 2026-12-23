#pragma once
// A scripted transport and a clock that only moves when told: Exchange without sockets and without sleeping.
#include "datazoo/http/exchange.hpp"

#include <deque>

namespace script {
using namespace datazoo::http;
using std::chrono::milliseconds;

struct FakeClock : Clock {
	TimePoint now = TimePoint(std::chrono::hours(1));
	int64_t unix_seconds = 1700000000;
	std::vector<int64_t> slept;
	TimePoint Now() override {
		return now;
	}
	int64_t UnixSeconds() override {
		return unix_seconds;
	}
	void Sleep(milliseconds t) override {
		slept.push_back(t.count());
		now += t;
	}
	int64_t Slept() const {
		int64_t sum = 0;
		for (auto t : slept) {
			sum += t;
		}
		return sum;
	}
};

struct Sending {
	int connection; // number of the connection, from 1
	HeaderList extra;
	bool cancellable;
	std::string Authorization() const {
		for (auto &h : extra) {
			if (h.first == "Authorization") {
				return h.second;
			}
		}
		return "";
	}
};

struct FakeSite : Transport {
	FakeClock &clock;
	std::deque<Attempt> answers; // the last one repeats
	std::vector<Sending> sent;
	int opened = 0, closed = 0;
	explicit FakeSite(FakeClock &clock) : clock(clock) {
	}

	struct Line : Connection {
		FakeSite &site;
		int number;
		Line(FakeSite &site, int number) : site(site), number(number) {
		}
		~Line() override {
			site.closed++;
		}
		Attempt Send(const Request &, const HeaderList &extra, const Canceller &canceller) override {
			site.sent.push_back({number, extra, static_cast<bool>(canceller.stopped)});
			auto a = site.answers.front();
			if (site.answers.size() > 1) {
				site.answers.pop_front();
			}
			site.clock.now += a.took;
			return a;
		}
	};
	std::unique_ptr<Connection> Open(const Origin &) override {
		return std::unique_ptr<Connection>(new Line(*this, ++opened));
	}
	std::string Identity(const Origin &) const override {
		return "tls";
	}
};

inline Attempt Answer(int status, HeaderList headers = {}, std::string body = "") {
	Attempt a;
	a.response = {status, std::move(headers), std::move(body)};
	a.sent = Sent::YES;
	a.reusable = true;
	a.took = milliseconds(5);
	return a;
}
inline Attempt Fail(Failure failure, Sent sent, int64_t took = 5) {
	Attempt a;
	a.failure = failure;
	a.sent = sent;
	a.error = "it broke";
	a.took = milliseconds(took);
	return a;
}

struct World {
	FakeClock clock;
	FakeSite site {clock};
	ConnectionPool pool;
	SharedGovernor governor;
	Policy policy;
	Canceller canceller;
	Authenticator *login = nullptr;

	explicit World(std::deque<Attempt> answers) {
		site.answers = std::move(answers);
	}
	static Request Ask(const std::string &method = "GET") {
		return Request::Make(method, ParseUrl("https://api.example.com/items?a=1"));
	}
	Outcome Run(Request r = Ask()) {
		return Exchange({site, pool, governor, clock}, std::move(r), canceller, policy, login).Run();
	}
};
} // namespace script
