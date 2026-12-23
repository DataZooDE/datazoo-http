#pragma once
// The fields of one small JSON object. Token answers need no more, and DuckDB's yyjson is not there without DuckDB.
#include <cstdint>
#include <map>
#include <string>

namespace datazoo {
namespace oauth2 {

struct JsonField {
	enum Kind { STRING, NUMBER, OTHER } kind = OTHER;
	std::string text;     // of a STRING, decoded
	double number = 0;    // of a NUMBER, or of the first element of an array of numbers
};
using JsonFields = std::map<std::string, JsonField>;

//! False unless `text` is exactly one well-formed JSON object with distinct names. Nested values are checked, not kept.
bool ReadJsonObject(const std::string &text, JsonFields &out);

} // namespace oauth2
} // namespace datazoo
