// The test extension: pages(site, ...) reads a fake::Site through PagedScan; site_stats(site) tells what the site saw.
#include "fake_site.hpp"

#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb_compat.hpp"

namespace duckdb {
namespace {

struct PagesBind : public TableFunctionData {
	string site, extra;
	std::map<string, int64_t> p {{"ranges", 4},  {"rows", 1000}, {"page_rows", 100}, {"streams", 4}, {"decode_ms", 0},
	                             {"latency", 0}, {"pad", 0},     {"fail", -1},       {"drop", 0},    {"throttle", 0},
	                             {"pause", 1},   {"heavy", 0},   {"retries", 0},     {"page_bytes", 1 << 20}, {"fail_range", -1},
	                             {"ids", -1},    {"ids_page", 500}, {"ids_latency", 0}, {"ids_fail", -1}, {"ids_heavy", 0},
	                             {"first", -1}};
};

struct PagesGlobal : public GlobalTableFunctionState {
	unique_ptr<datazoo::http::PagedScan> scan;
	idx_t MaxThreads() const override {
		return scan->MaxThreads();
	}
};

struct PagesLocal : public LocalTableFunctionState {
	datazoo::http::PagedScan::Local scan;
};

unique_ptr<FunctionData> BindPages(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                   duckdb_compat::BindNames &names) {
	auto bind = make_uniq<PagesBind>();
	bind->site = StringValue::Get(input.inputs[0]);
	for (auto &entry : bind->p) {
		auto value = duckdb_compat::FindNamedParameter(input.named_parameters, entry.first);
		if (value && !value->IsNull()) {
			entry.second = value->GetValue<int64_t>();
		}
	}
	for (auto name : {"latency", "pad", "drop", "throttle", "pause", "heavy", "first"}) {
		bind->extra += string("&") + name + "=" + to_string(bind->p[name]);
	}
	for (auto name : {"range_id", "row_id"}) {
		names.emplace_back(name);
		types.push_back(LogicalType::BIGINT);
	}
	return unique_ptr<FunctionData>(std::move(bind));
}

unique_ptr<GlobalTableFunctionState> InitPages(ClientContext &context, TableFunctionInitInput &input) {
	auto &bind = input.bind_data->Cast<PagesBind>();
	auto p = bind.p;
	auto &site = fake::Site::Get(bind.site);
	datazoo::http::PagedScanOptions options {
	    static_cast<size_t>(p["ranges"]),
	    static_cast<size_t>(p["streams"]),
	    [&bind, &site, p](size_t range) mutable {
		    const auto fails = p["fail"] >= 0 && (p["fail_range"] < 0 || p["fail_range"] == static_cast<int64_t>(range));
		    auto extra = bind.extra + (fails ? "&fail=" + to_string(p["fail"]) : "") + "&token=sEcReT";
		    return std::unique_ptr<datazoo::http::PageSource>(
		        new fake::Source(site, bind.site, extra, static_cast<int64_t>(range), p["rows"], p["page_rows"], p["decode_ms"]));
	    },
	    {site, site.pool, site.governor, datazoo::http::Clock::System()},
	    {},
	    nullptr,
	    nullptr,
	    static_cast<size_t>(p["page_bytes"])};
	if (p["ids"] >= 0) { // a listing whose ids are read in ranges of page_rows
		auto extra = "&latency=" + to_string(p["ids_latency"]) + "&heavy=" + to_string(p["ids_heavy"]) + "&fail=" + to_string(p["ids_fail"]) +
		             "&throttle=" + to_string(p["throttle"]) + "&pause=" + to_string(p["pause"]) + "&first=" + to_string(p["first"]);
		auto rows = bind.extra + (p["fail"] >= 0 ? "&fail=" + to_string(p["fail"]) : "");
		options.listing = std::make_shared<fake::Listing>(site, bind.site, extra, rows, p["ids"], p["ids_page"], p["page_rows"]);
	}
	options.policy.max_retries = p["throttle"] ? 5 : static_cast<int>(p["retries"]);
	auto result = make_uniq<PagesGlobal>();
	result->scan = make_uniq<datazoo::http::PagedScan>(context, std::move(options), "Site cannot be reached");
	return unique_ptr<GlobalTableFunctionState>(std::move(result));
}

unique_ptr<LocalTableFunctionState> InitPagesLocal(ExecutionContext &, TableFunctionInitInput &, GlobalTableFunctionState *) {
	return make_uniq<PagesLocal>();
}

void ReadPages(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	input.global_state->Cast<PagesGlobal>().scan->Read(context, input, input.local_state->Cast<PagesLocal>().scan, output);
}

OperatorPartitionData PartitionPages(ClientContext &, TableFunctionGetPartitionInput &input) {
	return datazoo::http::PagedScan::Partition(input.local_state->Cast<PagesLocal>().scan);
}

struct StatsState : public GlobalTableFunctionState {
	bool done = false;
};

unique_ptr<FunctionData> BindStats(ClientContext &, TableFunctionBindInput &input, vector<LogicalType> &types,
                                   duckdb_compat::BindNames &names) {
	auto bind = make_uniq<PagesBind>();
	bind->site = StringValue::Get(input.inputs[0]);
	for (auto name : {"requests", "active", "most_active", "throttled", "most_held"}) {
		names.emplace_back(name);
		types.push_back(LogicalType::BIGINT);
	}
	return unique_ptr<FunctionData>(std::move(bind));
}

unique_ptr<GlobalTableFunctionState> InitStats(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<StatsState>();
}

void ReadStats(ClientContext &, TableFunctionInput &input, DataChunk &output) {
	auto &state = input.global_state->Cast<StatsState>();
	if (state.done) {
		return;
	}
	state.done = true;
	auto &site = fake::Site::Get(input.bind_data->Cast<PagesBind>().site);
	idx_t column = 0;
	for (auto value : {&site.requests, &site.active, &site.most_active, &site.throttled, &site.most_held}) {
		output.SetValue(column++, 0, Value::BIGINT(value->load()));
	}
	output.SetCardinality(1);
}

} // namespace

void LoadScanTest(ExtensionLoader &loader) {
	TableFunction pages("pages", {LogicalType::VARCHAR}, ReadPages, BindPages, InitPages, InitPagesLocal);
	for (auto &entry : PagesBind().p) {
		duckdb_compat::AddNamedParameter(pages, entry.first, LogicalType::BIGINT);
	}
	pages.get_partition_data = PartitionPages;
	loader.RegisterFunction(pages);
	loader.RegisterFunction(TableFunction("site_stats", {LogicalType::VARCHAR}, ReadStats, BindStats, InitStats));
}
} // namespace duckdb
