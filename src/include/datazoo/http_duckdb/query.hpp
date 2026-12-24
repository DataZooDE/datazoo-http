#pragma once
// What a request inherits from the DuckDB query it is made for: when to stop, whether it is allowed, where it is logged. The last two also
// for requests without a query.
#include "datazoo/http/redactor.hpp"
#include "datazoo/http/transport.hpp"

#include "duckdb.hpp"
#include "duckdb/common/file_opener.hpp"

#include <atomic>

namespace datazoo {
namespace http {

//! Throws PermissionException if enable_external_access is off. `who`: "Example cannot be reached".
void RequireExternalAccess(duckdb::ClientContext &context, const std::string &who);
//! For threads of a host program, which have no query. The caller sees to it that the database stays open.
void RequireExternalAccess(duckdb::DatabaseInstance &db, const std::string &who);

//! For requests that stand for a file: DuckDB's own rule, so that allowed_directories and allowed_paths count. Throws the
//! PermissionException of DuckDB's file system.
void RequireFileAccess(duckdb::ClientContext &context, const std::string &path);

//! The query a file is opened for, for the canceller and the log of its handle. Empty if there is none, and for a handle that other
//! connections use too, such as the file of an attached database: it outlives the statement, and its requests may then neither be
//! stopped by that connection nor touch its context. They are logged for the DatabaseInstance.
duckdb::weak_ptr<duckdb::ClientContext> OwningQuery(duckdb::optional_ptr<duckdb::FileOpener> opener, duckdb::FileOpenFlags flags);

//! A ClientContext is not made for several threads: only those that work on its running query may use this. For what is kept longer
//! see OwningQuery.
//!
//! Ctrl-C, max_execution_time and an error elsewhere in the query; `stop`: the scan itself is over (may be null).
class QueryCanceller {
public:
	explicit QueryCanceller(duckdb::ClientContext &context, const std::atomic<bool> *stop = nullptr) : context(context), stop(stop) {
	}
	bool Stopped() const;
	//! Throws DuckDB's own error for the reason if stopped.
	void Check() const;
	//! For Exchange. Both the query and `stop` must outlive it.
	Canceller Get() const;

private:
	duckdb::ClientContext &context;
	const std::atomic<bool> *stop;
};

//! One entry in DuckDB's HTTP log: method, URL without the values of its query, status, duration. No headers.
//! `redactor` may be null. `logger`: the one of the context when the scan began. It is replaced, and freed, after each
//! statement, so other connections must not ask a context for it.
void LogAttempt(duckdb::Logger &logger, const Redactor *redactor, const Request &request, const Attempt &attempt);
//! The same entry for a request without a query, with DuckDB's context id of the database. Any thread, while the database is open.
void LogAttempt(duckdb::DatabaseInstance &db, const Redactor *redactor, const Request &request, const Attempt &attempt);

} // namespace http
} // namespace datazoo
