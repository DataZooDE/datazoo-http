httplib 0.53.1 exactly as DuckDB 2.0.1 bundles it (`third_party/httplib`: upstream plus DuckDB's transform and patches). Do not edit.

Used when the DuckDB being built against has an older one (1.5.6: 0.27), and by the standalone tests. The version is
checked in CMakeLists.txt. To update, copy the file from the DuckDB release.
