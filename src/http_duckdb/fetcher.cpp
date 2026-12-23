#include "fetcher.hpp"

#include "duckdb/parallel/async_result.hpp"
#include "duckdb/parallel/interrupt.hpp"
#include "duckdb/parallel/task_executor.hpp"
#include "duckdb/storage/buffer_manager.hpp"
#include "duckdb/storage/temporary_memory_manager.hpp"

#ifndef DATAZOO_HTTP_DUCKDB_2
#error "define DATAZOO_HTTP_DUCKDB_2 to 1 (DuckDB 2.0) or 0 (1.5)"
#endif
#if DATAZOO_HTTP_DUCKDB_2
#include "duckdb/common/serializer/async_task_queue.hpp"
#endif

namespace datazoo {
namespace http {

#if DATAZOO_HTTP_DUCKDB_2

class TaskRunner::Impl {
public:
	struct Task : public duckdb::AsyncTask {
		std::function<void()> body;
		explicit Task(std::function<void()> body) : body(std::move(body)) {
		}
		void Execute() override {
			body();
		}
	};
	Impl(duckdb::ClientContext &context, size_t at_once) : queue(context, at_once) {
	}
	duckdb::ManagedAsyncTaskQueue queue;
};

bool TaskRunner::Available() const {
	return impl->queue.IsAsync();
}
void TaskRunner::Run(std::function<void()> task) {
	// Size 0: the queue counts bytes until a task is done, which fits writes. Here they begin to matter when it is done;
	// see PageMemory.
	impl->queue.Register(duckdb::make_uniq<Impl::Task>(std::move(task)), 0);
}
bool TaskRunner::Help() {
	return false; // the queue does not offer it, and the async pool has threads of its own
}
void TaskRunner::Close() {
	try {
		impl->queue.Close();
	} catch (...) { // NOLINT: tasks do not throw, and nobody is left to hear about anything else
	}
}

std::function<void()> ResumeCallback(const duckdb::TableFunctionInput &input) {
	if (!input.interrupt_state || input.results_execution_mode != duckdb::AsyncResultsExecutionMode::TASK_EXECUTOR) {
		return nullptr;
	}
	auto state = *input.interrupt_state;
	return [state] { state.Callback(); };
}
void SetParked(duckdb::TableFunctionInput &input) {
	input.async_result = duckdb::AsyncResultType::BLOCKED;
}

#else

class TaskRunner::Impl {
public:
	struct Task : public duckdb::BaseExecutorTask {
		std::function<void()> body;
		Task(duckdb::TaskExecutor &executor, std::function<void()> body) : BaseExecutorTask(executor), body(std::move(body)) {
		}
		void ExecuteTask() override {
			body();
		}
		std::string TaskType() const override {
			return "HTTPRequest";
		}
	};
	explicit Impl(duckdb::ClientContext &context, size_t) : executor(context) {
	}
	duckdb::TaskExecutor executor;
};

bool TaskRunner::Available() const {
	return true;
}
void TaskRunner::Run(std::function<void()> task) {
	impl->executor.ScheduleTask(duckdb::make_uniq<Impl::Task>(impl->executor, std::move(task)));
}
bool TaskRunner::Help() {
	duckdb::shared_ptr<duckdb::Task> task;
	if (!impl->executor.GetTask(task)) {
		return false;
	}
	task->Execute(duckdb::TaskExecutionMode::PROCESS_ALL);
	return true;
}
void TaskRunner::Close() {
	try {
		impl->executor.WorkOnTasks(); // ~TaskExecutor does not wait
	} catch (...) { // NOLINT
	}
}

std::function<void()> ResumeCallback(const duckdb::TableFunctionInput &) {
	return nullptr;
}
void SetParked(duckdb::TableFunctionInput &) {
	throw duckdb::InternalException("a scan cannot give its thread back on DuckDB 1.5");
}

#endif

TaskRunner::TaskRunner(duckdb::ClientContext &context, size_t at_once) : impl(new Impl(context, at_once)) {
}
TaskRunner::~TaskRunner() = default;

class PageMemory::Impl {
public:
	explicit Impl(duckdb::ClientContext &context) : context(context) {
	}
	duckdb::ClientContext &context;
	size_t most = 0;
	duckdb::unique_ptr<duckdb::TemporaryMemoryState> state;
};

PageMemory::PageMemory(duckdb::ClientContext &context, size_t streams) : impl(new Impl(context)) {
	impl->state = duckdb::TemporaryMemoryManager::Get(context).Register(context);
	impl->state->SetMinimumReservation(1); // one page at a time needs no promise
	// the same bounds as DuckDB's own read-ahead of files: 64 MiB for each stream, an eighth of the memory
	const auto limit = duckdb::BufferManager::GetBufferManager(context).GetMaxMemory();
	impl->most = static_cast<size_t>(duckdb::MinValue<duckdb::idx_t>(limit / 8, streams * (duckdb::idx_t(64) << 20)));
}
PageMemory::~PageMemory() = default;

size_t PageMemory::Reserve(size_t bytes) {
	impl->state->SetRemainingSizeAndUpdateReservation(impl->context, duckdb::MaxValue<size_t>(duckdb::MinValue(bytes, impl->most), 1));
	return static_cast<size_t>(impl->state->GetReservation());
}

} // namespace http
} // namespace datazoo
