#include "datazoo/http_duckdb/query.hpp"

#include "duckdb/common/enum_util.hpp"
#include "duckdb/logging/log_type.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/client_data.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb_compat.hpp"

// Set by CMake from the DuckDB source tree. Not __has_include: that also finds the headers of a DuckDB in /usr/include.
#ifndef DATAZOO_HTTP_DUCKDB_2
#error "define DATAZOO_HTTP_DUCKDB_2 to 1 (DuckDB 2.0) or 0 (1.5)"
#endif

namespace datazoo {
namespace http {

namespace {
//! Has it been switched off? `holder`: a query's context or the database.
template <class HOLDER>
bool NoExternalAccess(HOLDER &holder) {
	duckdb::Value value;
	return duckdb_compat::TryGetContextSetting(holder, "enable_external_access", value) && !value.IsNull() && !value.template GetValue<bool>();
}
} // namespace

void RequireExternalAccess(duckdb::ClientContext &context, const std::string &who) {
	if (NoExternalAccess(context)) {
		throw duckdb::PermissionException("%s: enable_external_access is false in this session", who);
	}
}

void RequireExternalAccess(duckdb::DatabaseInstance &db, const std::string &who) {
	if (NoExternalAccess(db)) {
		throw duckdb::PermissionException("%s: enable_external_access is false in this database", who);
	}
}

void RequireFileAccess(duckdb::ClientContext &context, const std::string &path) {
	auto &config = duckdb::DBConfig::GetConfig(context);
#if DATAZOO_HTTP_DUCKDB_2
	const bool may = config.CanAccessFile(path, duckdb::FileType::FILE_TYPE_REGULAR, duckdb::ClientData::Get(context).file_opener.get());
#else
	const bool may = config.CanAccessFile(path, duckdb::FileType::FILE_TYPE_REGULAR);
#endif
	if (!may) {
		throw duckdb::PermissionException("Cannot access file \"%s\" - file system operations are disabled by configuration", path);
	}
}

duckdb::weak_ptr<duckdb::ClientContext> OwningQuery(duckdb::optional_ptr<duckdb::FileOpener> opener, duckdb::FileOpenFlags flags) {
	auto context = flags.MultiClientAccess() ? nullptr : duckdb::FileOpener::TryGetClientContext(opener);
	return context ? duckdb::weak_ptr<duckdb::ClientContext>(context->shared_from_this()) : duckdb::weak_ptr<duckdb::ClientContext>();
}

void QueryCanceller::Check() const {
	if (stop && *stop) { // first: after the scan is over the context may not be asked any more
		throw duckdb::InterruptException();
	}
#if DATAZOO_HTTP_DUCKDB_2
	context.BlockingInterruptCheck(); // IsInterrupted() misses max_execution_time
#else
	if (context.IsInterrupted()) {
		throw duckdb::InterruptException();
	}
#endif
}

bool QueryCanceller::Stopped() const {
	try {
		Check();
	} catch (const duckdb::InterruptException &) {
		return true;
	}
	return false;
}

Canceller QueryCanceller::Get() const {
	Canceller canceller;
	auto self = *this;
	canceller.stopped = [self] { return self.Stopped(); };
	return canceller;
}

namespace {
//! The names of the parameters stay, their values go: a next link carries tokens and filters.
std::string WithoutValues(const std::string &target) {
	const auto query = target.find('?');
	if (query == std::string::npos) {
		return target;
	}
	auto out = target.substr(0, query);
	for (size_t at = query; at != std::string::npos;) {
		const auto end = target.find('&', at + 1);
		const auto part = target.substr(at, end == std::string::npos ? end : end - at);
		const auto eq = part.find('=');
		out += eq == std::string::npos ? part.substr(0, 1) + "redacted" : part.substr(0, eq + 1) + "redacted";
		at = end;
	}
	return out;
}

duckdb::Value StatusName(int status) {
	try {
		return duckdb::Value(duckdb::EnumUtil::ToString(static_cast<duckdb::HTTPStatusCode>(status)));
	} catch (const std::exception &) {
		return duckdb::Value(std::to_string(status));
	}
}
} // namespace

void LogAttempt(duckdb::Logger &logger, const Redactor *redactor, const Request &request, const Attempt &attempt) {
	using duckdb::LogicalType;
	using duckdb::Value;
	using Type = duckdb::HTTPLogType;
	try {
		if (!logger.ShouldLog(Type::NAME, Type::LEVEL)) {
			return;
		}
		auto clean = [&](const std::string &text) { return Value(redactor ? redactor->Redact(text) : text); };
		const auto now = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch());
		const auto took = std::chrono::duration_cast<std::chrono::microseconds>(attempt.took);
		const auto no_headers = Value::MAP(LogicalType::VARCHAR, LogicalType::VARCHAR, {}, {});
		const uint64_t length = request.body_source ? request.body_source_bytes : request.body.size();
		// the fields of HTTPLogType::GetLogType, so that parse_duckdb_logs('HTTP') reads the entry
		duckdb::child_list_t<Value> sent = {
		    {"type", Value(request.method)},
		    {"url", clean(request.origin.Base() + WithoutValues(request.target))},
		    {"headers", no_headers},
		    {"start_time", Value::TIMESTAMP(duckdb::timestamp_t((now - took).count()))},
		    {"duration_ms", Value::BIGINT(attempt.took.count())},
#if DATAZOO_HTTP_DUCKDB_2
		    {"duration_us", Value::BIGINT(took.count())},
#endif
		    {"request_body_length", length ? Value::UBIGINT(length) : Value(LogicalType::UBIGINT)}};
		duckdb::child_list_t<Value> received = {{"status", attempt.response.status ? StatusName(attempt.response.status) : Value()},
		                                        {"reason", clean(attempt.error)},
		                                        {"headers", no_headers}};
		logger.WriteLog(Type::NAME, Type::LEVEL,
		                Value::STRUCT({{"request", Value::STRUCT(std::move(sent))}, {"response", Value::STRUCT(std::move(received))}})
		                    .ToString());
	} catch (...) { // NOLINT: a log must not fail a query
	}
}

void LogAttempt(duckdb::DatabaseInstance &db, const Redactor *redactor, const Request &request, const Attempt &attempt) {
	LogAttempt(duckdb::Logger::Get(db), redactor, request, attempt); // unlike a context's logger it lives as long as the database
}

} // namespace http
} // namespace datazoo
