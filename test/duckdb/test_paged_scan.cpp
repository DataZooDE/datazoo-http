// PagedScan in a real DuckDB. The same file for each DuckDB line; differences are named by kAsync.
#include "fake_site.hpp"

#include "datazoo/http_duckdb/query.hpp"

#include "duckdb/common/local_file_system.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#if DATAZOO_HTTP_DUCKDB_2
#include "duckdb/main/query_result_stream.hpp"
#include "duckdb/parallel/interrupt.hpp"
#endif

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <future>
#include <random>

namespace duckdb {
void LoadScanTest(ExtensionLoader &loader);
}

using Catch::Matchers::ContainsSubstring;
using std::chrono::milliseconds;

using namespace datazoo::http;

namespace {
constexpr bool kAsync = DATAZOO_HTTP_DUCKDB_2; // an async pool, parking and max_execution_time

struct Db {
	duckdb::DuckDB db;
	duckdb::Connection con;

	static duckdb::DBConfig *Config() {
		static duckdb::DBConfig config;
		config.SetOptionByName("allocator_background_threads", duckdb::Value(true));
		return &config;
	}
	explicit Db(int threads = 4, int async_threads = 4) : db(nullptr, Config()), con(db) {
		duckdb::ExtensionLoader loader(*db.instance, "scan_test");
		duckdb::LoadScanTest(loader);
		Do("SET threads=" + std::to_string(threads));
		if (kAsync) {
			Do("SET async_threads=" + std::to_string(async_threads));
		}
	}
	void Do(const std::string &sql) {
		auto result = con.Query(sql);
		INFO(sql);
		if (result->HasError()) {
			FAIL(result->GetError());
		}
	}
	std::string Error(const std::string &sql) {
		auto result = con.Query(sql);
		return result->HasError() ? result->GetError() : "no error";
	}
	//! All rows, one line each.
	std::string Rows(const std::string &sql) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			return result->GetError();
		}
		std::string out;
		for (auto &row : *result) {
			for (duckdb::idx_t i = 0; i < result->ColumnCount(); i++) {
				out += (i ? "," : "") + row.template GetValue<duckdb::Value>(i).ToString();
			}
			out += "\n";
		}
		return out;
	}
	int64_t Number(const std::string &sql) {
		return std::stoll(Rows(sql));
	}
};

//! A result that is computed as it is fetched.
struct Stream {
#if DATAZOO_HTTP_DUCKDB_2
	duckdb::QueryResultStream<duckdb::ChunkFormat> result;
	Stream(duckdb::Connection &con, const std::string &sql) : result(con.Submit(sql)) {
	}
	bool Fetch() {
		return result.Fetch() != nullptr;
	}
#else
	duckdb::unique_ptr<duckdb::QueryResult> result;
	Stream(duckdb::Connection &con, const std::string &sql) : result(con.SendQuery(sql)) {
	}
	bool Fetch() {
		return !result->HasError() && result->Fetch();
	}
#endif
};

int64_t Millis(const std::function<void()> &what) {
	const auto start = std::chrono::steady_clock::now();
	what();
	return std::chrono::duration_cast<milliseconds>(std::chrono::steady_clock::now() - start).count();
}

//! A site of its own for each test.
std::string Name() {
	static std::atomic<int> n {0};
	return "s" + std::to_string(n++);
}
fake::Site &Site(const std::string &name) {
	return fake::Site::Get(name);
}
std::string Pages(const std::string &site, const std::string &options) {
	return "pages('" + site + "', " + options + ")";
}
//! Interrupts the connection after a while.
struct Interrupt {
	std::thread thread;
	Interrupt(Db &db, int after_ms)
	    : thread([&db, after_ms] {
		      std::this_thread::sleep_for(milliseconds(after_ms));
		      db.con.Interrupt();
	      }) {
	}
	~Interrupt() {
		thread.join();
	}
};
} // namespace

TEST_CASE("all rows, in the order of the ranges, whatever the threads", "[scan]") {
	std::string expected;
	for (int range = 0; range < 7; range++) {
		for (int row = 0; row < 250; row++) {
			expected += std::to_string(range) + "," + std::to_string(row) + "\n";
		}
	}
	for (int threads : {1, 2, 8}) {
		for (int async_threads : {0, 1, 8}) {
			for (int streams : {1, 3, 16}) {
				Db db(threads, async_threads);
				INFO(threads << " threads, " << async_threads << " async, " << streams << " streams");
				const auto sql = "FROM " + Pages(Name(), "ranges=7, rows=250, page_rows=60, latency=1, streams=" + std::to_string(streams));
				CHECK(db.Rows(sql) == expected);
				db.Do("CREATE TABLE t AS " + sql); // takes the order from get_partition_data
				CHECK(db.Rows("FROM t") == expected);
			}
			if (!kAsync) {
				break;
			}
		}
	}
}

TEST_CASE("pages larger than a vector, empty ranges, no ranges", "[scan]") {
	Db db;
	CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ranges=3, rows=20000, page_rows=7000")) == 60000);
	CHECK(db.Number("SELECT count(DISTINCT row_id) FROM " + Pages(Name(), "ranges=1, rows=20000, page_rows=7000")) == 20000);
	CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ranges=9, rows=0")) == 0);
	CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ranges=0")) == 0);
}

TEST_CASE("each page is asked for once, and never more at a time than allowed", "[scan]") {
	Db db(8, 8);
	const auto site = Name();
	db.Do("SELECT count(*) FROM " + Pages(site, "ranges=20, rows=300, latency=5, streams=3"));
	CHECK(Site(site).requests == 60);
	CHECK(Site(site).most_active <= 3);
	CHECK(Site(site).active == 0);
	CHECK(Site(site).held == 0);
}

TEST_CASE("the next page is fetched while one is decoded", "[scan][time]") {
	Db db(2, 4);
	const auto ms = Millis([&] { db.Do("SELECT count(*) FROM " + Pages(Name(), "ranges=1, rows=1000, latency=40, decode_ms=40")); });
	CHECK(ms < 650); // one after the other: 800; overlapped: 440
}

TEST_CASE("ranges are fetched side by side on one thread", "[scan][time]") {
	Db db(1, 8);
	const auto ms = Millis([&] { db.Do("SELECT count(*) FROM " + Pages(Name(), "ranges=8, rows=100, latency=100, streams=8")); });
	CHECK(ms < 400); // one after the other: 800
}

TEST_CASE("a page that is too heavy is asked for in smaller parts", "[scan]") {
	Db db;
	CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ranges=3, rows=500, page_rows=100, heavy=30")) == 1500);
}

TEST_CASE("errors keep their text, on the first page and later ones", "[scan]") {
	for (int threads : {1, 4}) {
		for (int async_threads : {0, 4}) {
			Db db(threads, async_threads);
			for (std::string at : {"0", "300"}) {
				const auto site = Name();
				CHECK(db.Error("FROM " + Pages(site, "ranges=5, fail_range=2, latency=2, fail=" + at)) ==
				      "IO Error: Site: 500 for the page at " + at);
				CHECK_THAT(db.Error("FROM " + Pages(site, "ranges=5, fail_range=2, drop=1, fail=" + at)),
				           ContainsSubstring("the connection broke"));
				CHECK(Site(site).active == 0);
			}
			CHECK(db.Number("SELECT 42") == 42);
		}
	}
}

TEST_CASE("rows before an error on a page ahead are still delivered", "[scan]") {
	Db db(1, 4);
	CHECK(db.Number("SELECT count(*) FROM (FROM " + Pages(Name(), "ranges=1, rows=9000, page_rows=3000, fail=6000") + " LIMIT 3000)") ==
	      3000);
}

TEST_CASE("an interrupt ends the query without waiting for the answer", "[scan][stop]") {
	for (int async_threads : {0, 1, 8}) {
		Db db(2, async_threads);
		INFO(async_threads << " async");
		const auto site = Name();
		std::string error;
		const auto ms = Millis([&] {
			Interrupt later(db, 100);
			error = db.Error("FROM " + Pages(site, "latency=20000, ranges=8, streams=8"));
		});
		CHECK_THAT(error, ContainsSubstring("INTERRUPT"));
		CHECK(ms < 600);
		CHECK(Site(site).active == 0);
		CHECK(db.Number("SELECT 42") == 42);
	}
}

TEST_CASE("an interrupt ends a pause the site asked for", "[scan][stop]") {
	for (int async_threads : {0, 4}) {
		Db db(2, async_threads);
		std::string error;
		const auto ms = Millis([&] {
			Interrupt later(db, 150);
			error = db.Error("FROM " + Pages(Name(), "ranges=4, throttle=2, pause=30"));
		});
		CHECK_THAT(error, ContainsSubstring("INTERRUPT"));
		CHECK(ms < 700);
	}
}

TEST_CASE("max_execution_time ends waits and pauses", "[scan][stop]") {
	if (!kAsync) {
		SKIP("DuckDB 1.5 has no such setting");
	}
	for (int async_threads : {0, 4}) {
		Db db(2, async_threads);
		db.Do("SET max_execution_time=200");
		for (std::string how : {"latency=20000", "throttle=2, pause=30"}) {
			std::string error;
			const auto ms = Millis([&] { error = db.Error("FROM " + Pages(Name(), how)); });
			INFO(async_threads << " async, " << how << ": " << error);
			CHECK_THAT(error, ContainsSubstring("Query exceeded maximum execution time"));
			CHECK(ms < 900);
		}
	}
}

TEST_CASE("a result that is dropped stops its requests", "[scan][stop]") {
	for (int async_threads : {0, 4}) {
		Db db(2, async_threads);
		const auto site = Name();
		duckdb::unique_ptr<Stream> result;
		const auto first = Millis([&] {
			result = duckdb::make_uniq<Stream>(db.con, "FROM " + Pages(site, "ranges=50, rows=100000, page_rows=3000, latency=30"));
			REQUIRE(result->Fetch());
		});
		const auto ms = Millis([&] { result.reset(); });
		INFO(async_threads << " async, first rows after " << first << " ms, " << Site(site).requests << " requests");
		CHECK(first < 1000);
		CHECK(ms < 200);
		CHECK(db.Number("SELECT 42") == 42);
		CHECK(Site(site).active == 0);
		CHECK(Site(site).requests < 300);
	}
}

TEST_CASE("a LIMIT stops early", "[scan][stop]") {
	Db db(2, 4);
	const auto site = Name();
	CHECK(db.Number("SELECT count(*) FROM (FROM " + Pages(site, "ranges=50, rows=100000, page_rows=3000, latency=5") + " LIMIT 10)") == 10);
	CHECK(Site(site).requests < 100);
	CHECK(Site(site).active == 0);
}

TEST_CASE("a LIMIT does not wait for a page that is only read ahead", "[scan][stop]") {
	for (int threads : {1, 4}) { // with one, no other thread can happen to take the slow request
		for (std::string how : {"ranges=8", "ids=2000, ids_page=200, ids_latency=3000"}) {
			Db db(threads, 4);
			const auto site = Name();
			INFO(threads << " threads, " << how);
			std::string rows;
			const auto ms = Millis([&] { rows = db.Rows("FROM " + Pages(site, how + ", latency=3000, first=1") + " LIMIT 2"); });
			CHECK(rows == "0,0\n0,1\n");
			CHECK(ms < 1000);
			CHECK(Site(site).active == 0);
		}
	}
}

TEST_CASE("a pause holds up neither another site nor a computation", "[scan][pause]") {
	if (!kAsync) {
		SKIP("DuckDB 1.5: a waiting scan keeps its thread");
	}
	for (int async_threads : {0, 2}) {
		Db db(2, async_threads);
		INFO(async_threads << " async");
		const auto site = Name();
		std::string paused;
		std::thread first([&] {
			duckdb::Connection con(db.db);
			auto result = con.Query("SELECT count(*) FROM " + Pages(site, "ranges=1, rows=400, throttle=4, pause=2"));
			paused = result->HasError() ? result->GetError() : result->Fetch()->GetValue(0, 0).ToString();
		});
		while (Site(site).throttled == 0) {
			std::this_thread::sleep_for(milliseconds(1));
		}
		const auto ms = Millis([&] {
			CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ranges=4, rows=1000, latency=2")) == 4000);
			CHECK(db.Number("SELECT 42") == 42);
		});
		first.join();
		CHECK(ms < 1000); // the pause: 2000
		CHECK(paused == "400");
	}
}

TEST_CASE("pages that come faster than they are read stay few", "[scan][memory]") {
	Db db(1, 8);
	const auto site = Name();
	db.Do("SELECT count(*) FROM " + Pages(site, "ranges=30, rows=1000, pad=1000000, decode_ms=5, streams=4"));
	CHECK(Site(site).requests == 300);
	CHECK(Site(site).most_held <= 8 * 1000100); // one read and one ahead for each of the four streams
	CHECK(Site(site).held == 0);
}

TEST_CASE("with little memory one page at a time", "[scan][memory]") {
	Db db(1, 8);
	db.Do("SET memory_limit='40MB'"); // an eighth is 5 MB
	const auto site = Name();
	db.Do("SELECT count(*) FROM " +
	      Pages(site, "ranges=16, rows=300, pad=4000000, decode_ms=2, streams=16, page_bytes=4000000"));
	CHECK(Site(site).requests == 48);
	CHECK(Site(site).most_held <= 3 * 4000100);
}

TEST_CASE("two scans in one query", "[scan]") {
	Db db(2, 2);
	CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "latency=2") + " a JOIN " + Pages(Name(), "latency=2") +
	                " b USING (range_id, row_id)") == 4000);
}

TEST_CASE("a scan that may not give its thread back waits on it", "[scan]") {
	for (int async_threads : {0, 2}) {
		Db db(2, async_threads);
		CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "latency=2, throttle=4, pause=0") + " POSITIONAL JOIN " +
		                Pages(Name(), "latency=1")) == 4000);
		db.Do("SET debug_physical_table_scan_execution_strategy='SYNCHRONOUS'");
		CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "latency=2, throttle=4, pause=0")) == 4000);
	}
}

TEST_CASE("nothing is sent without external access", "[scan]") {
	Db db;
	db.Do("SET enable_external_access=false");
	const auto site = Name();
	CHECK(db.Error("FROM " + Pages(site, "ranges=1")) ==
	      "Permission Error: Site cannot be reached: enable_external_access is false in this session");
	CHECK(Site(site).requests == 0);
}

TEST_CASE("requests are in DuckDB's log, without the values of the query", "[scan][log]") {
	Db db;
	db.Do("CALL enable_logging('HTTP')");
	const auto site = Name();
	db.Do("FROM " + Pages(site, "ranges=1, rows=200, throttle=2, pause=0"));
	const std::string log = "FROM duckdb_logs WHERE type = 'HTTP'";
	CHECK(db.Number("SELECT count(*) " + log) == 3);
	CHECK(db.Number("SELECT count(*) " + log + " AND message LIKE '%sEcReT%'") == 0);
	CHECK(db.Rows("SELECT DISTINCT request.type, request.url FROM duckdb_logs_parsed('HTTP')") ==
	      "GET,https://" + site +
	          ".test/items?range=redacted&from=redacted&limit=redacted&rows=redacted&latency=redacted&pad=redacted&drop=redacted&"
	          "throttle=redacted&pause=redacted&heavy=redacted&first=redacted&token=redacted\n");
	CHECK(db.Rows("SELECT response.status, count(*) FROM duckdb_logs_parsed('HTTP') GROUP BY ALL ORDER BY ALL") ==
	      "OK_200,2\nTooManyRequests_429,1\n");
}

TEST_CASE("the log knows the length of a body, wherever it comes from", "[log]") {
	Db db;
	db.Do("CALL enable_logging('HTTP')");
	auto &logger = duckdb::Logger::Get(*db.db.instance);
	auto request = Request::Make("PUT", ParseUrl("https://files.test/a?key=sEcReT"));
	LogAttempt(logger, nullptr, request, Attempt());
	request.body = "12345";
	LogAttempt(logger, nullptr, request, Attempt());
	request.body.clear();
	request.body_source = [](uint64_t, char *, size_t) { return size_t(0); };
	request.body_source_bytes = 7000000;
	LogAttempt(logger, nullptr, request, Attempt());
	CHECK(db.Rows("SELECT request.request_body_length FROM duckdb_logs_parsed('HTTP') ORDER BY ALL NULLS FIRST") ==
	      "NULL\n5\n7000000\n");
}

TEST_CASE("a thread without a query: the external access check of the database", "[access][host]") {
	Db db;
	auto refused = [&] {
		return std::async(std::launch::async, [&]() -> std::string {
			try {
				RequireExternalAccess(*db.db.instance, "Site cannot be reached");
				return "";
			} catch (const duckdb::PermissionException &e) {
				return duckdb::ErrorData(e).Message();
			}
		}).get();
	};
	CHECK(refused().empty());
	db.Do("SET enable_external_access=false");
	CHECK(refused() == "Permission Error: Site cannot be reached: enable_external_access is false in this database");
}

TEST_CASE("a thread without a query logs the same entry as a query", "[log][host]") {
	Db db;
	auto request = Request::Make("POST", ParseUrl("https://files.test/a/tOkEn?key=sEcReT&flag"));
	request.body = "bOdY";
	request.headers = {{"Authorization", "hEaDeR"}};
	Attempt attempt;
	attempt.took = milliseconds(12);
	attempt.response.status = 503;
	attempt.error = "refused tOkEn";
	Redactor redactor;
	redactor.Add("tOkEn");
	auto host = [&] {
		std::async(std::launch::async, [&] { LogAttempt(*db.db.instance, &redactor, request, attempt); }).get();
	};
	host(); // logging is off
	db.Do("CALL enable_logging('HTTP')");
	host();
	LogAttempt(duckdb::Logger::Get(*db.con.context), &redactor, request, attempt);
	const std::string both = "FROM duckdb_logs_parsed('HTTP')";
	CHECK(db.Number("SELECT count(*) " + both) == 2);
	CHECK(db.Rows("SELECT DISTINCT request.type, request.url, request.headers, request.duration_ms, request.request_body_length, "
	              "response.status, response.reason, response.headers " + both) ==
	      "POST,https://files.test/a/***?key=redacted&redacted,{},12,4,ServiceUnavailable_503,refused ***,{}\n");
	for (auto secret : {"tOkEn", "sEcReT", "flag", "bOdY", "hEaDeR"}) {
		CHECK(db.Number("SELECT count(*) FROM duckdb_logs WHERE contains(message, '" + std::string(secret) + "')") == 0);
	}
	CHECK(db.Rows("SELECT scope, count(*) FROM duckdb_logs WHERE type = 'HTTP' GROUP BY ALL ORDER BY ALL") == "CONNECTION,1\nDATABASE,1\n");
}

TEST_CASE("ranges handed out by a listing come in the order of the listing", "[scan][listing]") {
	std::string expected;
	for (int range = 0; range < 21; range++) {
		for (int row = 0; row < (range == 20 ? 30 : 50); row++) {
			expected += std::to_string(range) + "," + std::to_string(row) + "\n";
		}
	}
	for (int threads : {1, 2, 8}) {
		for (int async_threads : {0, 1, 8}) {
			for (int streams : {1, 3, 16}) {
				Db db(threads, async_threads);
				INFO(threads << " threads, " << async_threads << " async, " << streams << " streams");
				const auto site = Name();
				const auto sql = "FROM " + Pages(site, "ids=1030, ids_page=200, ids_latency=2, page_rows=50, latency=1, streams=" +
				                                           std::to_string(streams));
				CHECK(db.Rows(sql) == expected);
				CHECK(Site(site).listings == 6);
				CHECK(Site(site).requests == 6 + 21);
				CHECK(Site(site).most_active <= streams + 1);
				db.Do("CREATE TABLE t AS " + sql);
				CHECK(db.Rows("FROM t") == expected);
			}
			if (!kAsync) {
				break;
			}
		}
	}
}

TEST_CASE("a listing without ids, and one in smaller pages", "[scan][listing]") {
	for (int async_threads : {0, 4}) {
		Db db(4, async_threads);
		CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ids=0, ids_latency=5")) == 0);
		CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ids=1000, ids_page=400, ids_heavy=100, page_rows=50")) == 1000);
	}
}

TEST_CASE("ranges are read while the listing goes on", "[scan][listing][time]") {
	Db db(1, 8);
	// 10 listing pages of 30 ms, 40 batches of 30 ms, 4 at a time; one after the other: 1500, listing first: 600
	const auto ms = Millis([&] {
		CHECK(db.Number("SELECT count(*) FROM " +
		                Pages(Name(), "ids=4000, ids_page=400, ids_latency=30, page_rows=100, latency=30, streams=4")) == 4000);
	});
	CHECK(ms < 500);
}

TEST_CASE("a listing goes no further than the reading needs", "[scan][listing][memory]") {
	Db db(1, 8);
	const auto site = Name();
	CHECK(db.Number("SELECT count(*) FROM (FROM " + Pages(site, "ids=1000000, ids_page=400, page_rows=100, streams=4") + " LIMIT 10)") == 10);
	CHECK(Site(site).listings < 40);
	CHECK(Site(site).active == 0);
}

TEST_CASE("errors, interrupts and pauses of a listing", "[scan][listing][stop]") {
	for (int threads : {1, 4}) {
		for (int async_threads : {0, 4}) {
			Db db(threads, async_threads);
			INFO(threads << " threads, " << async_threads << " async");
			for (std::string at : {"0", "400"}) {
				CHECK(db.Error("FROM " + Pages(Name(), "ids=1000, ids_page=200, ids_latency=2, ids_fail=" + at)) ==
				      "IO Error: Listing: 500 at " + at);
			}
			CHECK(db.Error("FROM " + Pages(Name(), "ids=1000, ids_page=200, fail=0")) == "IO Error: Site: 500 for the page at 0");
			CHECK(db.Number("SELECT count(*) FROM " + Pages(Name(), "ids=2000, ids_page=200, throttle=3, pause=0")) == 2000);
			const auto site = Name();
			std::string error;
			const auto ms = Millis([&] {
				Interrupt later(db, 100);
				error = db.Error("FROM " + Pages(site, "ids=1000, ids_page=200, ids_latency=20000"));
			});
			CHECK_THAT(error, ContainsSubstring("INTERRUPT"));
			CHECK(ms < 600);
			CHECK(Site(site).active == 0);
		}
	}
}

#if DATAZOO_HTTP_DUCKDB_2
TEST_CASE("the thread that resumes a scan may hold the last reference to it", "[scan][stop]") {
	// DuckDB keeps the scan's task alive during the callback. If the query ends meanwhile, the scan is destroyed right there,
	// on a thread that the scan's own queue or timer waits for.
	struct LastOwner : duckdb::Task {
		std::unique_ptr<PagedScan> scan;
		std::shared_ptr<void> parts; // as a product keeps its pool and governor: in a catalog that may be detached
		std::promise<void> destroyed;
		duckdb::TaskExecutionResult Execute(duckdb::TaskExecutionMode) override {
			return duckdb::TaskExecutionResult::TASK_FINISHED;
		}
		void Reschedule() override {
			scan.reset();
			parts.reset();
			destroyed.set_value();
		}
		std::string TaskType() const override {
			return "LastOwner";
		}
	};
	for (int async_threads : {0, 4}) {
		const auto name = Name();
		auto &site = Site(name);
		Db db(2, async_threads);
		auto owner = duckdb::make_shared_ptr<LastOwner>();
		PagedScanOptions options {
		    8, 8,
		    [&](size_t range) {
			    return std::unique_ptr<PageSource>(
			        new fake::Source(site, name, "&latency=30&pad=0&token=x", static_cast<int64_t>(range), 1000, 100, 0));
		    },
		    {site, site.pool, site.governor, Clock::System()}};
		std::promise<uint32_t> limit_at_release;
		owner->parts = std::shared_ptr<void>(nullptr, [&](void *) {
			std::lock_guard<std::mutex> guard(site.governor.lock);
			limit_at_release.set_value(site.governor.governor.Limit());
		});
		options.owner = owner->parts;
		owner->scan.reset(new PagedScan(*db.con.context, std::move(options), "Site cannot be reached"));
		duckdb::InterruptState state {duckdb::weak_ptr<duckdb::Task>(owner)};
		duckdb::TableFunctionInput input(nullptr, nullptr, nullptr);
		input.results_execution_mode = duckdb::AsyncResultsExecutionMode::TASK_EXECUTOR;
		input.interrupt_state = &state;
		PagedScan::Local local;
		duckdb::DataChunk chunk;
		chunk.Initialize(*db.con.context, {duckdb::LogicalType::BIGINT, duckdb::LogicalType::BIGINT});
		owner->scan->Read(*db.con.context, input, local, chunk);
		CHECK(input.async_result.GetResultType() == duckdb::AsyncResultType::BLOCKED);
		CHECK(owner->destroyed.get_future().wait_for(std::chrono::seconds(10)) == std::future_status::ready);
		auto limit = [&] {
			std::lock_guard<std::mutex> guard(site.governor.lock);
			return site.governor.governor.Limit();
		};
		for (int i = 0; i < 1000 && limit() != 1; i++) {
			std::this_thread::sleep_for(milliseconds(1));
		}
		auto released = limit_at_release.get_future();
		REQUIRE(released.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
		CHECK(released.get() == 1); // the parts outlive the scan
		CHECK(limit() == 1); // the scan has closed its queue and deregistered
		CHECK(site.active == 0);
	}
}
#endif

TEST_CASE("queries that end at any moment leave nothing behind", "[scan][stress]") {
	const auto seed = std::random_device {}();
	INFO("seed " << seed);
	std::mt19937 random(seed);
	const auto rounds = std::getenv("SCAN_STRESS") ? std::stoi(std::getenv("SCAN_STRESS")) : 60;
	for (int i = 0; i < rounds; i++) {
		Db db(1 + static_cast<int>(random() % 4), static_cast<int>(random() % 4));
		const auto site = Name();
		const auto options = "ranges=12, rows=2000, streams=" + std::to_string(1 + random() % 8) +
		                     ", latency=" + std::to_string(random() % 4) + (random() % 2 ? ", throttle=3, pause=0" : "") +
		                     (random() % 4 ? "" : ", fail=700, fail_range=5");
		const auto listed = random() % 2 ? ", ids=20000, ids_page=1000, ids_latency=2" : "";
		const int after = static_cast<int>(random() % 40);
		switch (random() % 3) {
		case 0: {
			Interrupt later(db, after);
			db.con.Query("SELECT count(*) FROM " + Pages(site, options + listed));
			break;
		}
		case 1: {
			Stream result(db.con, "FROM " + Pages(site, options + listed));
			std::this_thread::sleep_for(milliseconds(after));
			break; // dropped, perhaps before its first row
		}
		default:
			db.con.Query("FROM " + Pages(site, options + listed) + " LIMIT " + std::to_string(random() % 5000));
		}
		REQUIRE(db.Number("SELECT 42") == 42);
		REQUIRE(Site(site).active == 0);
	}
}

TEST_CASE("a request for a file follows DuckDB's rule for files", "[access]") {
	Db db;
	auto refused = [&](const std::string &path) {
		try {
			db.con.BeginTransaction();
			RequireFileAccess(*db.con.context, path);
			db.con.Rollback();
			return std::string();
		} catch (const std::exception &e) {
			db.con.Rollback();
			return duckdb::ErrorData(e).Message();
		}
	};
	CHECK(refused("site://a/x").empty());
	db.Do("SET allowed_directories='[site://a/]'");
	db.Do("SET allowed_paths='[site://c/one]'");
	db.Do("SET enable_external_access=false");
	CHECK(refused("site://a/x").empty());
	CHECK(refused("site://c/one").empty());
	for (auto path : {"site://b/x", "site://ab", "site://c/two", "site://"}) {
		INFO(path);
		CHECK(refused(path) == "Permission Error: Cannot access file \"" + std::string(path) + "\" - file system operations are disabled by configuration");
	}
	CHECK_THAT(db.Error("SELECT * FROM read_text('/tmp/x')"), ContainsSubstring(refused("/tmp/x"))); // DuckDB's words
}

namespace {
//! probe://here/<path> is the local file; remembers for whom each one was opened.
struct ProbeFileSystem : public duckdb::LocalFileSystem {
	struct Opened {
		bool shared;
		const duckdb::ClientContext *owner;
	};
	std::vector<Opened> &opened;

	explicit ProbeFileSystem(std::vector<Opened> &opened) : opened(opened) {
	}
	static std::string Path(const std::string &path) {
		return path.compare(0, 13, "probe://here/") == 0 ? path.substr(13) : path;
	}
	bool CanHandleFile(const std::string &path) override {
		return path.compare(0, 13, "probe://here/") == 0;
	}
	bool IsManuallySet() override {
		return true;
	}
	std::string CanonicalizePath(const std::string &path, duckdb::optional_ptr<duckdb::FileOpener>) override {
		return path;
	}
	std::string GetName() const override {
		return "ProbeFileSystem";
	}
	bool FileExists(const std::string &path, duckdb::optional_ptr<duckdb::FileOpener> opener) override {
		return LocalFileSystem::FileExists(Path(path), opener);
	}
	duckdb::vector<duckdb::OpenFileInfo> Glob(const std::string &path, duckdb::FileOpener *) override {
		return {duckdb::OpenFileInfo(path)};
	}
	duckdb::unique_ptr<duckdb::FileHandle> OpenFile(const std::string &path, duckdb::FileOpenFlags flags,
	                                                duckdb::optional_ptr<duckdb::FileOpener> opener) override {
		opened.push_back({flags.MultiClientAccess(), OwningQuery(opener, flags).lock().get()});
		return LocalFileSystem::OpenFile(Path(path), flags, opener);
	}
};
} // namespace

TEST_CASE("an attached database file belongs to no query", "[query]") {
	const std::string file = "owning_query_test.duckdb";
	std::remove(file.c_str());
	{
		Db made;
		made.Do("ATTACH '" + file + "' AS a");
		made.Do("CREATE TABLE a.t AS SELECT 1 i");
	}
	std::vector<ProbeFileSystem::Opened> opened;
	Db db;
	db.db.GetFileSystem().RegisterSubSystem(duckdb::make_uniq<ProbeFileSystem>(opened));
	db.Do("ATTACH 'probe://here/" + file + "' AS z (READ_ONLY)");
	size_t shared = 0;
	for (auto &o : opened) {
		shared += o.shared;
		CHECK((!o.shared || !o.owner)); // another connection will read it on its threads
	}
	CHECK(shared > 0);
	opened.clear();
	db.Do("SELECT octet_length(content) FROM read_blob('probe://here/" + file + "')");
	REQUIRE(!opened.empty());
	for (auto &o : opened) {
		CHECK(o.owner == db.con.context.get());
	}
	CHECK(OwningQuery(nullptr, duckdb::FileFlags::FILE_FLAGS_READ).lock() == nullptr);
	std::remove(file.c_str());
}
