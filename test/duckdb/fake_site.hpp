#pragma once
// A paged API without a network, in real time. A request says how it is answered:
//   /items?range=2&from=100&limit=50&rows=1000&latency=20&pad=0...
// first=0: the latency of the first page of the first range, and of the first page of a listing.
#include "datazoo/http_duckdb/paged_scan.hpp"

#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#include <thread>

namespace fake {
using namespace datazoo::http;
using std::chrono::milliseconds;

inline std::map<std::string, int64_t> Parameters(const std::string &target) {
	std::map<std::string, int64_t> out;
	size_t at = target.find('?');
	while (at != std::string::npos && at + 1 < target.size()) {
		const auto end = target.find('&', at + 1);
		const auto part = target.substr(at + 1, end == std::string::npos ? end : end - at - 1);
		const auto eq = part.find('=');
		if (part.find_first_not_of("-0123456789", eq + 1) == std::string::npos) {
			out[part.substr(0, eq)] = std::stoll(part.substr(eq + 1));
		}
		at = end;
	}
	return out;
}

struct Site : Transport {
	std::atomic<int64_t> requests {0}, listings {0}, active {0}, most_active {0}, throttled {0};
	std::atomic<int64_t> held {0}, most_held {0}; // body bytes sent and not used up
	std::mutex lock;
	std::set<std::string> seen;
	ConnectionPool pool;
	SharedGovernor governor;

	static void Most(std::atomic<int64_t> &most, int64_t now) {
		for (auto old = most.load(); now > old && !most.compare_exchange_weak(old, now);) {
		}
	}

	struct Line : Connection {
		Site &site;
		explicit Line(Site &site) : site(site) {
		}
		Attempt Send(const Request &request, const HeaderList &, const Canceller &canceller) override {
			const auto start = std::chrono::steady_clock::now();
			site.requests++;
			site.listings += request.target.compare(0, 5, "/ids?") == 0;
			Most(site.most_active, ++site.active);
			auto a = Answer(request, canceller, start);
			site.active--;
			a.took = std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - start);
			return a;
		}
		Attempt Answer(const Request &request, const Canceller &canceller, TimePoint start) {
			auto p = Parameters(request.target);
			Attempt a;
			const bool first = p["first"] >= 0 && p["range"] == 0 && p["from"] == 0;
			for (const auto end = start + milliseconds(p[first ? "first" : "latency"]); std::chrono::steady_clock::now() < end;) {
				if (canceller.Stopped()) {
					a.failure = Failure::CANCELLED;
					a.error = "cancelled";
					return a;
				}
				std::this_thread::sleep_for(milliseconds(1));
			}
			a.sent = Sent::YES;
			a.reusable = true;
			if (p["throttle"] && (p["from"] / p["limit"]) % p["throttle"] == p["throttle"] - 1) {
				std::lock_guard<std::mutex> guard(site.lock);
				if (site.seen.insert(request.target).second) {
					site.throttled++;
					a.response = {429, {{"retry-after", std::to_string(p["pause"])}}, ""};
					return a;
				}
			}
			if (p.count("fail") && p["from"] == p["fail"]) {
				if (p["drop"]) {
					a.failure = Failure::RECEIVE;
					a.error = "the connection broke";
					a.reusable = false;
				} else {
					a.response = {500, {}, "broken"};
				}
				return a;
			}
			if (p["heavy"] && p["limit"] > p["heavy"]) {
				a.failure = Failure::TOO_LARGE;
				a.error = "too large";
				a.reusable = false;
				return a;
			}
			const auto to = std::min(p["rows"], p["from"] + p["limit"]);
			a.response.status = 200;
			a.response.body = std::to_string(to) + " " + std::string(static_cast<size_t>(p["pad"]), 'x');
			Most(site.most_held, site.held += static_cast<int64_t>(a.response.body.size()));
			return a;
		}
	};
	std::unique_ptr<Connection> Open(const Origin &) override {
		return std::unique_ptr<Connection>(new Line(*this));
	}
	std::string Identity(const Origin &) const override {
		return "fake";
	}

	//! One per name, for the whole process.
	static Site &Get(const std::string &name) {
		static std::mutex lock;
		static std::map<std::string, std::unique_ptr<Site>> sites;
		std::lock_guard<std::mutex> guard(lock);
		auto &site = sites[name];
		if (!site) {
			site.reset(new Site());
		}
		return *site;
	}
};

//! Reads one range of a Site.
struct Source : PageSource {
	Site &site;
	std::string name, extra;
	int64_t range, rows, limit, decode_ms;
	int64_t next = 0, at = 0, to = 0;
	std::string body;
	int64_t held = 0;
	bool busy = false;

	Source(Site &site, std::string name, std::string extra, int64_t range, int64_t rows, int64_t limit, int64_t decode_ms)
	    : site(site), name(std::move(name)), extra(std::move(extra)), range(range), rows(rows), limit(limit), decode_ms(decode_ms) {
	}
	~Source() override {
		site.held -= held;
	}
	Request Next() override {
		return Request::Make("GET", ParseUrl("https://" + name + ".test/items?range=" + std::to_string(range) + "&from=" +
		                                     std::to_string(next) + "&limit=" + std::to_string(limit) + "&rows=" +
		                                     std::to_string(rows) + extra));
	}
	PageStep Accept(Response &answer) override {
		if (answer.status != 200) {
			throw duckdb::IOException("Site: %d for the page at %lld", answer.status, static_cast<long long>(next));
		}
		body = std::move(answer.body);
		held = static_cast<int64_t>(body.size());
		at = next;
		to = std::stoll(body);
		next = to;
		busy = decode_ms > 0;
		return to < rows ? PageStep::MORE : PageStep::DONE;
	}
	PageStep Failed(const Outcome &outcome) override {
		if (outcome.attempt.failure == Failure::TOO_LARGE && limit > 1) {
			limit /= 2;
			return PageStep::SMALLER_PAGE;
		}
		return PageSource::Failed(outcome);
	}
	void Decode(duckdb::DataChunk &output) override {
		if (busy) {
			for (const auto end = std::chrono::steady_clock::now() + milliseconds(decode_ms); std::chrono::steady_clock::now() < end;) {
			}
			busy = false;
		}
		const auto count = std::min<int64_t>(to - at, STANDARD_VECTOR_SIZE);
		for (int64_t i = 0; i < count; i++) {
			output.SetValue(0, static_cast<duckdb::idx_t>(i), duckdb::Value::BIGINT(range));
			output.SetValue(1, static_cast<duckdb::idx_t>(i), duckdb::Value::BIGINT(at + i));
		}
		output.SetCardinality(static_cast<duckdb::idx_t>(count));
		at += count;
		if (count == 0) {
			site.held -= held;
			held = 0;
			body = std::string();
		}
	}
};

//! Lists `ids` ids, `limit` for each request, and hands them out as ranges of `batch` rows.
struct Listing : RangeListing {
	Site &site;
	std::string name, extra, batch_extra;
	int64_t ids, limit, batch;
	int64_t next = 0, range = 0;

	Listing(Site &site, std::string name, std::string extra, std::string batch_extra, int64_t ids, int64_t limit, int64_t batch)
	    : site(site), name(std::move(name)), extra(std::move(extra)), batch_extra(std::move(batch_extra)), ids(ids), limit(limit),
	      batch(batch) {
	}
	Request Next() override {
		return Request::Make("GET", ParseUrl("https://" + name + ".test/ids?from=" + std::to_string(next) + "&limit=" +
		                                     std::to_string(limit) + "&rows=" + std::to_string(ids) + extra));
	}
	PageStep Accept(Response &answer, std::vector<std::unique_ptr<PageSource>> &ranges) override {
		if (answer.status != 200) {
			throw duckdb::IOException("Listing: %d at %lld", answer.status, static_cast<long long>(next));
		}
		site.held -= static_cast<int64_t>(answer.body.size());
		const int64_t to = std::stoll(answer.body);
		for (; next < to; next += batch) {
			ranges.emplace_back(new Source(site, name, batch_extra, range++, std::min(batch, to - next), batch, 0));
		}
		next = to;
		return to < ids ? PageStep::MORE : PageStep::DONE;
	}
	PageStep Failed(const Outcome &outcome) override {
		if (outcome.attempt.failure == Failure::TOO_LARGE && limit > 1) {
			limit /= 2;
			return PageStep::SMALLER_PAGE;
		}
		return RangeListing::Failed(outcome);
	}
};
} // namespace fake
