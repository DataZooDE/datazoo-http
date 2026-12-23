#pragma once
// A table function over a paged HTTP API: the product knows its pages, PagedScan does the rest.
#include "datazoo/http/exchange.hpp"
#include "datazoo/http/redactor.hpp"

#include "duckdb.hpp"
#include "duckdb/function/table_function.hpp"

namespace datazoo {
namespace http {

enum class PageStep {
	MORE,        // the page is readable, another one follows
	DONE,        // the page is readable and the last one
	SMALLER_PAGE // nothing to read; Next() asks for less
};

//! The pages of one range. Used by one thread at a time, but not always the same one.
class PageSource {
public:
	virtual ~PageSource() = default;
	//! The first request, and after each Accept that did not say DONE the next one. The page accepted before may not have been
	//! decoded yet: Accept has to keep both its rows and what Next needs.
	virtual Request Next() = 0;
	//! Any answer, whatever its status; throws if it is an error. May take the body out of it.
	virtual PageStep Accept(Response &answer) = 0;
	//! No answer: connection, time-out, too large. Throws by default; a page that was too heavy may return SMALLER_PAGE.
	virtual PageStep Failed(const Outcome &outcome);
	//! The next rows of the page accepted last; no rows when it is used up.
	virtual void Decode(duckdb::DataChunk &output) = 0;
};

//! Hands out the ranges while others are read already, if they are not known at the start: a listing of ids that are then
//! fetched in batches. One thread at a time, and not for long: other threads wait for it.
class RangeListing {
public:
	virtual ~RangeListing() = default;
	//! As for PageSource.
	virtual Request Next() = 0;
	//! Appends the ranges of this page, possibly none, in the order their rows are to come out. DONE: there are no others.
	virtual PageStep Accept(Response &answer, std::vector<std::unique_ptr<PageSource>> &ranges) = 0;
	virtual PageStep Failed(const Outcome &outcome);
};

struct PagedScanOptions {
	size_t ranges = 1;
	//! How many ranges have a request at the same time.
	size_t streams = 4;
	//! The source of a range, asked once per range in rising order, on a scan thread. Must not send requests.
	std::function<std::unique_ptr<PageSource>(size_t range)> open;
	//! See `owner`.
	ExchangeParts parts;
	Policy policy;
	//! Asked by several threads at a time. May be null.
	std::shared_ptr<Authenticator> login;
	//! Cleans the URLs for DuckDB's log. May be null.
	std::shared_ptr<const Redactor> redactor;
	//! The size of a page as far as it is known before the first one arrives.
	size_t expected_page_bytes = size_t(1) << 20;
	//! Instead of `ranges` and `open`. Its requests come on top of `streams`, one at a time; the next one goes out when fewer than
	//! `streams` ranges are left to open. What the ranges hold until then is not counted as memory.
	std::shared_ptr<RangeListing> listing;
	//! Owns `parts` and whatever `open` refers to; let go after the last use. A scan may still be closing on another thread when
	//! its query is over and the database is detached.
	std::shared_ptr<const void> owner;
};

//! A member of the product's global state. On DuckDB 2.0 waiting requests are on DuckDB's async pool and a scan without a page
//! gives its thread back; on 1.5 they are on threads of the scan, at most one for each stream, and a scan without a page waits.
class PagedScan {
public:
	//! A member of the product's local state.
	class Local {
	public:
		Local();
		~Local();

	private:
		friend class PagedScan;
		struct Range;
		std::unique_ptr<Range> range;
		size_t batch = 0;
	};

	//! `who`: the start of the error if external access is off, "Example cannot be reached".
	PagedScan(duckdb::ClientContext &context, PagedScanOptions options, const std::string &who);
	//! Stops the requests that are under way and waits until they have noticed.
	~PagedScan();

	//! For GlobalTableFunctionState::MaxThreads.
	duckdb::idx_t MaxThreads() const;
	//! The body of the table function.
	void Read(duckdb::ClientContext &context, duckdb::TableFunctionInput &input, Local &local, duckdb::DataChunk &output);
	//! For get_partition_data: rows come in the order of the ranges.
	static duckdb::OperatorPartitionData Partition(const Local &local);

private:
	class Impl;
	std::unique_ptr<Impl> impl;
};

} // namespace http
} // namespace datazoo
