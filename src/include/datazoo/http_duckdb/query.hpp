#pragma once
// What a request inherits from the DuckDB query it is made for: when to stop, whether it is allowed, where it is logged.
#include "datazoo/http/redactor.hpp"
#include "datazoo/http/transport.hpp"

#include "duckdb.hpp"

#include <atomic>

namespace datazoo {
namespace http {

//! Throws PermissionException if enable_external_access is off. `who`: "Example cannot be reached".
void RequireExternalAccess(duckdb::ClientContext &context, const std::string &who);

//! For requests that stand for a file: DuckDB's own rule, so that allowed_directories and allowed_paths count. Throws the
//! PermissionException of DuckDB's file system.
void RequireFileAccess(duckdb::ClientContext &context, const std::string &path);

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
//! `redactor` may be null. `logger`: the one of the context when the scan began; it is replaced after each statement.
void LogAttempt(duckdb::Logger &logger, const Redactor *redactor, const Request &request, const Attempt &attempt);

} // namespace http
} // namespace datazoo
