#include "fetcher.hpp"

#include "duckdb/parallel/async_result.hpp"
#include "duckdb/parallel/interrupt.hpp"
#include "duckdb/storage/buffer_manager.hpp"
#include "duckdb/storage/temporary_memory_manager.hpp"

#ifndef DATAZOO_HTTP_DUCKDB_2
#error "define DATAZOO_HTTP_DUCKDB_2 to 1 (DuckDB 2.0) or 0 (1.5)"
#endif
#if DATAZOO_HTTP_DUCKDB_2
#include "duckdb/common/serializer/async_task_queue.hpp"
#else
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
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

//! Not DuckDB's workers: a waiting scan holds one, perhaps the only one, so it would have to run tasks itself. It could then not
//! return its rows before a request ended that is only read ahead, and that a LIMIT may never need.
class TaskRunner::Impl {
public:
	Impl(duckdb::ClientContext &, size_t at_once) : at_once(at_once) {
	}
	~Impl() {
		Close();
	}
	void Run(std::function<void()> task) {
		{
			std::lock_guard<std::mutex> guard(lock);
			tasks.push_back(std::move(task));
			if (tasks.size() > idle && threads.size() < at_once) {
				try {
					threads.emplace_back([this] { Work(); });
				} catch (...) {
					if (threads.empty()) {
						tasks.pop_back();
						throw;
					}
				}
			}
		}
		changed.notify_one();
	}
	void Close() {
		{
			std::lock_guard<std::mutex> guard(lock);
			closed = true;
		}
		changed.notify_all();
		for (auto &thread : threads) {
			thread.join();
		}
		threads.clear();
	}

private:
	void Work() {
		std::unique_lock<std::mutex> guard(lock);
		while (true) {
			idle++;
			changed.wait(guard, [this] { return closed || !tasks.empty(); });
			idle--;
			if (tasks.empty()) {
				return;
			}
			auto task = std::move(tasks.front());
			tasks.pop_front();
			guard.unlock();
			task();
			task = nullptr; // what it holds goes before the lock is taken
			guard.lock();
		}
	}

	const size_t at_once;
	std::mutex lock;
	std::condition_variable changed;
	std::deque<std::function<void()>> tasks;
	std::vector<std::thread> threads; // started when they are needed, kept until the scan ends
	size_t idle = 0;
	bool closed = false;
};

bool TaskRunner::Available() const {
	return true;
}
void TaskRunner::Run(std::function<void()> task) {
	impl->Run(std::move(task));
}
void TaskRunner::Close() {
	impl->Close();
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
