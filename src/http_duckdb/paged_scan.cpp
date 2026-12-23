#include "datazoo/http_duckdb/paged_scan.hpp"

#include "datazoo/http/due_timer.hpp"
#include "datazoo/http_duckdb/query.hpp"
#include "fetcher.hpp"

#include <deque>

namespace datazoo {
namespace http {

using std::chrono::milliseconds;

namespace {
constexpr milliseconds kAsk {10}; // how often a wait asks whether to stop

//! One answer: written by the thread that sends the request, read by the scan. Knows nothing of the scan, because it may
//! outlive it in a local state.
struct Page {
	explicit Page(size_t charge) : charge(charge) {
	}
	bool begun = false;           // inline only
	const void *sender = nullptr; // inline only: the local state whose thread sends the request
	std::unique_ptr<Exchange> exchange; // used by one thread at a time: the one that runs the task or, inline, the scan's

	std::mutex lock;
	std::condition_variable changed;
	bool done = false;
	Outcome outcome;
	std::exception_ptr error;
	std::vector<std::function<void()>> resume;
	size_t charge; // what the budget counts for it

	bool Done() {
		std::lock_guard<std::mutex> guard(lock);
		return done;
	}
	//! False if the page is there already; `callback` is not called then.
	bool ResumeWhenDone(std::function<void()> callback) {
		std::lock_guard<std::mutex> guard(lock);
		if (done) {
			return false;
		}
		resume.push_back(std::move(callback));
		return true;
	}
};
using PagePtr = std::shared_ptr<Page>;

//! The memory of the pages that are asked for or not used up yet. Their size is known only when they arrive, so a request
//! counts with the largest page so far.
class Budget {
public:
	Budget(duckdb::ClientContext &context, size_t streams, size_t expected) : memory(context, streams), largest(std::max<size_t>(expected, 1)) {
	}
	//! For a page the scan can do without. False: no room now.
	bool TryTake(size_t &charge) {
		std::lock_guard<std::mutex> guard(lock);
		const auto need = used + largest;
		if (need > granted) {
			granted = memory.Reserve(need * 2); // twice, to ask DuckDB less often
			if (need > granted) {
				return false;
			}
		}
		used += charge = largest;
		return true;
	}
	//! For the page the scan needs now: always allowed, so a scan without room still reads one page at a time.
	size_t Take() {
		std::lock_guard<std::mutex> guard(lock);
		used += largest;
		return largest;
	}
	void Arrived(size_t &charge, size_t bytes) {
		std::lock_guard<std::mutex> guard(lock);
		used = used - charge + bytes;
		charge = bytes;
		if (bytes > largest || (!seen && bytes > 0)) {
			largest = bytes;
			seen = true;
		}
	}
	void Return(size_t charge) {
		std::lock_guard<std::mutex> guard(lock);
		used -= charge;
	}

private:
	std::mutex lock;
	PageMemory memory;
	size_t granted = 0, used = 0, largest;
	bool seen = false;
};

class Announced {
public:
	Announced(SharedGovernor &shared, size_t streams) : shared(shared), streams(static_cast<uint32_t>(streams)) {
		std::lock_guard<std::mutex> guard(shared.lock);
		shared.governor.AddScan(this->streams);
	}
	~Announced() {
		std::lock_guard<std::mutex> guard(shared.lock);
		shared.governor.RemoveScan(streams);
	}

private:
	SharedGovernor &shared;
	uint32_t streams;
};

//! The scans whose requests this thread is running, innermost first.
struct Running {
	const void *scan;
	Running *outer;
	static Running *&Innermost() {
		static thread_local Running *innermost = nullptr;
		return innermost;
	}
	explicit Running(const void *scan) : scan(scan), outer(Innermost()) {
		Innermost() = this;
	}
	~Running() {
		Innermost() = outer;
	}
	static bool Has(const void *scan) {
		for (auto at = Innermost(); at; at = at->outer) {
			if (at->scan == scan) {
				return true;
			}
		}
		return false;
	}
};
} // namespace

PageStep PageSource::Failed(const Outcome &outcome) {
	throw duckdb::IOException("%s", outcome.attempt.error);
}
PageStep RangeListing::Failed(const Outcome &outcome) {
	throw duckdb::IOException("%s", outcome.attempt.error);
}

struct PagedScan::Local::Range {
	std::unique_ptr<PageSource> source;
	size_t batch = 0;
	PagePtr page;             // asked for, not accepted yet
	std::exception_ptr error; // from asking for it; raised when the scan gets there
	size_t charge = 0;        // of the page being decoded
	bool decoding = false;
	bool last = false;
};

PagedScan::Local::Local() = default;
PagedScan::Local::~Local() = default;

class PagedScan::Impl {
public:
	using Range = PagedScan::Local::Range;

	Impl(duckdb::ClientContext &context, PagedScanOptions options_p)
	    : options(std::move(options_p)), context(context), logger(context.logger), canceller(context, &stop),
	      budget(context, options.streams, options.expected_page_bytes), announced(options.parts.governor, AtOnce()),
	      timer([this] { return canceller.Stopped(); }), tasks(context, AtOnce()) {
		auto also = options.policy.observe;
		options.policy.observe = [this, also](const Request &request, const Attempt &attempt) {
			LogAttempt(*logger, options.redactor.get(), request, attempt);
			if (also) {
				also(request, attempt);
			}
		};
	}

	void Close() {
		stop = true;
		timer.Stop(); // first, so that no pause puts a request back into the queue
		tasks.Close();
	}

	static void CloseElsewhere(std::unique_ptr<Impl> self) {
		self->stop = true;
		auto kept = self->context.shared_from_this();
		std::thread([kept](std::unique_ptr<Impl> closing) { closing->Close(); }, std::move(self)).detach();
	}

	//! Without rows either the scan is over or, if SetParked was called, parked.
	void Read(duckdb::TableFunctionInput &input, Local &local, duckdb::DataChunk &output) {
		while (true) {
			canceller.Check();
			if (!local.range) {
				PagePtr listed;
				local.range = Claim(listed);
				if (listed) {
					if (!Await(listed, input, local)) {
						return;
					}
					continue;
				}
				if (!local.range) {
					return;
				}
				local.batch = local.range->batch;
			}
			auto &range = *local.range;
			if (range.decoding) {
				range.source->Decode(output);
				if (output.size() > 0) {
					return;
				}
				range.decoding = false;
				budget.Return(range.charge);
				if (range.last) {
					local.range.reset();
					std::lock_guard<std::mutex> guard(lock);
					open--;
					continue;
				}
			}
			if (range.error) {
				std::rethrow_exception(range.error);
			}
			if (!range.page) {
				range.page = Ask(range.source->Next(), budget.Take());
			}
			if (!Await(range.page, input, local)) {
				return;
			}
			Accept(range);
		}
	}

	PagedScanOptions options; // the first member, so that its owner goes last

private:
	size_t AtOnce() const {
		return options.streams + (options.listing ? 1 : 0);
	}

	//! The next range in order, or null: there is none, or `listed` has to arrive first. The ranges after it get their first
	//! request.
	std::unique_ptr<Range> Claim(PagePtr &listed) {
		std::lock_guard<std::mutex> guard(lock);
		ReadListing();
		if (ahead.empty() && !OpenNext()) {
			if (listing_error) {
				std::rethrow_exception(listing_error); // after the ranges before it
			}
			if (options.listing && !listing_done) {
				if (!listing_page) {
					listing_page = Ask(options.listing->Next(), budget.Take());
				}
				listed = listing_page;
			}
			return nullptr;
		}
		auto range = std::move(ahead.front());
		ahead.pop_front();
		OpenAhead();
		return range;
	}
	bool OpenNext() {
		std::unique_ptr<Range> range(new Range());
		if (options.listing) {
			if (listed_ranges.empty()) {
				return false;
			}
			range->source = std::move(listed_ranges.front());
			listed_ranges.pop_front();
		} else {
			if (next == options.ranges) {
				return false;
			}
			range->source = options.open(next);
		}
		range->batch = next;
		next++;
		open++;
		ahead.push_back(std::move(range));
		return true;
	}
	//! Takes the ranges out of a page of the listing that has arrived. Errors wait for Claim.
	void ReadListing() {
		if (!listing_page || !listing_page->Done()) {
			return;
		}
		auto page = std::move(listing_page);
		listing_page = nullptr;
		try {
			std::vector<std::unique_ptr<PageSource>> ranges;
			const auto step = Judge(*options.listing, *page, ranges);
			for (auto &range : ranges) {
				listed_ranges.push_back(std::move(range));
			}
			listing_done = step == PageStep::DONE;
		} catch (...) {
			listing_error = std::current_exception();
		}
		budget.Return(page->charge);
	}
	void ListAhead() {
		size_t charge;
		if (!options.listing || listing_page || listing_done || listing_error || !tasks.Available() ||
		    listed_ranges.size() >= options.streams || !budget.TryTake(charge)) {
			return;
		}
		try {
			listing_page = Ask(options.listing->Next(), charge);
		} catch (...) {
			listing_error = std::current_exception();
		}
	}
	void OpenAhead() {
		ReadListing();
		ListAhead();
		while (tasks.Available() && open < options.streams && (options.listing ? !listed_ranges.empty() : next < options.ranges)) {
			size_t charge;
			if (!budget.TryTake(charge)) {
				return;
			}
			try {
				OpenNext();
			} catch (...) { // the range is opened again, and the error raised, when a scan gets there
				budget.Return(charge);
				return;
			}
			AskAhead(*ahead.back(), charge);
			ListAhead();
		}
	}

	void AskAhead(Range &range, size_t charge) {
		try {
			range.page = Ask(range.source->Next(), charge);
		} catch (...) {
			range.error = std::current_exception();
		}
	}
	PagePtr Ask(Request request, size_t charge) {
		auto page = std::make_shared<Page>(charge);
		page->exchange.reset(new Exchange(options.parts, std::move(request), canceller.Get(), options.policy, options.login.get()));
		if (tasks.Available()) {
			Submit(page);
		}
		return page;
	}

	void Submit(const PagePtr &page) {
		tasks.Run([this, page] { Work(page); });
	}
	//! On a thread of the runner or the timer.
	void Work(const PagePtr &page) {
		Running running(this);
		TimePoint due;
		if (Advance(*page, due)) {
			return; // the scan may be gone from here on
		}
		const bool waits = timer.At(due, [this, page] {
			if (canceller.Stopped()) {
				Work(page); // sends nothing, so it need not queue
				return;
			}
			try {
				Submit(page);
			} catch (...) {
				Running running(this);
				Complete(*page, Outcome(), std::current_exception());
			}
		});
		if (!waits) {
			Outcome cancelled;
			cancelled.attempt.failure = Failure::CANCELLED;
			Complete(*page, std::move(cancelled), nullptr);
		}
	}
	//! At most one attempt, and never a pause. False: again at `due`.
	bool Advance(Page &page, TimePoint &due) {
		Outcome outcome;
		std::exception_ptr error;
		try {
			const auto step = page.exchange->Advance();
			if (!step.done) {
				due = step.due;
				return false;
			}
			outcome = page.exchange->Take();
		} catch (...) {
			error = std::current_exception();
		}
		Complete(page, std::move(outcome), error);
		return true;
	}
	void Complete(Page &page, Outcome outcome, std::exception_ptr error) {
		std::vector<std::function<void()>> resume;
		{
			std::lock_guard<std::mutex> guard(page.lock);
			if (page.done) {
				return;
			}
			budget.Arrived(page.charge, outcome.attempt.response.body.capacity());
			page.outcome = std::move(outcome);
			page.error = error;
			page.done = true;
			resume = std::move(page.resume);
			page.changed.notify_all();
		}
		for (auto &callback : resume) {
			callback(); // not under the lock: the scan may run at once, and even end
		}
	}

	//! True when the page is there; false when the scan is parked until it is.
	bool Await(const PagePtr &page, duckdb::TableFunctionInput &input, const Local &local) {
		const auto resume = ResumeCallback(input);
		if (!tasks.Available() && Sends(*page, local)) {
			return AwaitInline(page, resume, input);
		}
		if (resume) {
			if (page->ResumeWhenDone(resume)) {
				SetParked(input);
				return false;
			}
			return true;
		}
		while (!page->Done()) {
			canceller.Check();
			if (tasks.Help()) {
				continue;
			}
			std::unique_lock<std::mutex> guard(page->lock);
			if (!page->done) {
				page->changed.wait_for(guard, kAsk);
			}
		}
		return true;
	}
	//! Without other threads the first one that needs a page sends its request. Several may need the same page of a listing.
	bool Sends(Page &page, const Local &local) {
		std::lock_guard<std::mutex> guard(page.lock);
		if (!page.sender) {
			page.sender = &local;
		}
		return page.sender == &local;
	}
	//! No other thread sends requests, so this one does. Its pauses still go to the timer. So does the moment before the first
	//! attempt: DuckDB looks whether the query has been dropped only when a scan gives its thread back.
	bool AwaitInline(const PagePtr &page, const std::function<void()> &resume, duckdb::TableFunctionInput &input) {
		auto due = std::chrono::steady_clock::now();
		bool wait = resume && !page->begun;
		page->begun = true;
		while (!page->Done()) {
			if (!wait) {
				wait = !Advance(*page, due);
				continue;
			}
			wait = false;
			if (resume && timer.At(due, [this, resume] {
				    Running running(this);
				    resume();
			    })) {
				SetParked(input);
				return false;
			}
			for (auto now = std::chrono::steady_clock::now(); now < due; now = std::chrono::steady_clock::now()) {
				canceller.Check();
				std::this_thread::sleep_for(std::min<std::chrono::steady_clock::duration>(kAsk, due - now));
			}
		}
		return true;
	}

	//! What the product says about an answer. `out`: the ranges, if it is a page of a listing.
	template <class SOURCE, class... RANGES>
	PageStep Judge(SOURCE &source, Page &page, RANGES &...out) {
		if (page.error) {
			std::rethrow_exception(page.error);
		}
		auto &attempt = page.outcome.attempt;
		if (attempt.failure == Failure::CANCELLED) {
			canceller.Check(); // knows why
			throw duckdb::InterruptException();
		}
		return attempt.Answered() ? source.Accept(attempt.response, out...) : source.Failed(page.outcome);
	}

	void Accept(Range &range) {
		auto page = std::move(range.page);
		range.page = nullptr;
		const auto step = Judge(*range.source, *page);
		range.charge = page->charge;
		if (step == PageStep::SMALLER_PAGE) {
			budget.Return(range.charge);
			return;
		}
		range.decoding = true;
		range.last = step == PageStep::DONE;
		size_t charge;
		if (!range.last && tasks.Available() && budget.TryTake(charge)) {
			AskAhead(range, charge);
		}
		std::lock_guard<std::mutex> guard(lock);
		OpenAhead(); // there may be room now that was not there before
	}

	duckdb::ClientContext &context;
	duckdb::shared_ptr<duckdb::Logger> logger;
	std::atomic<bool> stop {false};
	QueryCanceller canceller;
	Budget budget;
	Announced announced;

	std::mutex lock; // for the listing and the ranges nobody reads yet
	std::deque<std::unique_ptr<Range>> ahead;
	size_t next = 0, open = 0;
	PagePtr listing_page; // asked for, not read yet
	std::deque<std::unique_ptr<PageSource>> listed_ranges;
	std::exception_ptr listing_error;
	bool listing_done = false;

	DueTimer timer;
	TaskRunner tasks;
};

PagedScan::PagedScan(duckdb::ClientContext &context, PagedScanOptions options, const std::string &who) {
	RequireExternalAccess(context, who);
	options.streams = std::max<size_t>(options.streams, 1);
	impl.reset(new Impl(context, std::move(options)));
}

PagedScan::~PagedScan() {
	if (!impl) {
		return;
	}
	if (!Running::Has(impl.get())) {
		impl->Close();
		return;
	}
	// The thread that resumed the scan can hold the last reference to it: DuckDB keeps the scan's task alive during the
	// callback, and other threads may have finished the query by then. That thread is one Close() waits for, so another one
	// has to close. It keeps the context, which the queue refers to.
	Impl::CloseElsewhere(std::move(impl));
}

duckdb::idx_t PagedScan::MaxThreads() const {
	auto &options = impl->options;
	return options.listing ? options.streams : std::max<size_t>(1, std::min(options.ranges, options.streams));
}

void PagedScan::Read(duckdb::ClientContext &, duckdb::TableFunctionInput &input, Local &local, duckdb::DataChunk &output) {
	impl->Read(input, local, output);
}

duckdb::OperatorPartitionData PagedScan::Partition(const Local &local) {
	return duckdb::OperatorPartitionData(local.batch);
}

} // namespace http
} // namespace datazoo
