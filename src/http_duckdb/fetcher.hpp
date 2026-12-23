#pragma once
// The only place that uses internal DuckDB API: where tasks run, and how a scan gives its thread back.
#include "datazoo/http/transport.hpp"

#include "duckdb.hpp"
#include "duckdb/function/table_function.hpp"

#include <functional>
#include <memory>

namespace datazoo {
namespace http {

//! Runs tasks beside the scan: on 2.0 in DuckDB's ManagedAsyncTaskQueue, on 1.5 on the regular workers.
class TaskRunner {
public:
	TaskRunner(duckdb::ClientContext &context, size_t at_once);
	~TaskRunner();

	//! False on 2.0 with async_threads = 0: there is no other thread to run a task, so Run must not be called.
	bool Available() const;
	//! From any thread. `task` must not throw.
	void Run(std::function<void()> task);
	//! Runs one task that nobody has begun, if the version allows it. For a scan thread that has to wait.
	bool Help();
	//! Waits for all tasks, helping to run them. Not to be called from a task.
	void Close();

private:
	class Impl;
	std::unique_ptr<Impl> impl;
};

//! The callback that resumes the scan, or an empty one if this call has to wait on its own thread.
std::function<void()> ResumeCallback(const duckdb::TableFunctionInput &input);
//! The table function returns no rows now and is called again after the callback. It may already have been called.
void SetParked(duckdb::TableFunctionInput &input);

//! How many bytes DuckDB lets this scan use for pages it does not need yet.
class PageMemory {
public:
	PageMemory(duckdb::ClientContext &context, size_t streams);
	~PageMemory();
	//! Asks for room for `bytes` in all; returns what is granted.
	size_t Reserve(size_t bytes);

private:
	class Impl;
	std::unique_ptr<Impl> impl;
};

} // namespace http
} // namespace datazoo
