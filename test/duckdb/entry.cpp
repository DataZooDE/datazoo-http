#include "duckdb.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {
void LoadScanTest(ExtensionLoader &loader);
}

extern "C" {
DUCKDB_CPP_EXTENSION_ENTRY(scan_test, loader) {
	duckdb::LoadScanTest(loader);
}
}
