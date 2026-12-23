#pragma once
// What DuckDB's httplib needs from DuckDB, for the standalone tests: the standard types under DuckDB's names.
#include <memory>
#include <mutex>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

namespace duckdb {
using std::shared_ptr;
using std::stringstream;
using std::unique_lock;
using std::unique_ptr;
template <class T, class... ARGS>
shared_ptr<T> make_shared_ptr(ARGS &&...args) {
	return std::make_shared<T>(std::forward<ARGS>(args)...);
}
} // namespace duckdb

namespace duckdb_re2 {
struct Regex : std::regex { // a type of this namespace: httplib finds RegexMatch by argument-dependent lookup
	explicit Regex(const std::string &pattern) : std::regex(Compile(pattern)) {
	}
	//! One at a time: libstdc++ fills a cache of the global locale while it compiles, without a lock.
	static std::regex Compile(const std::string &pattern) {
		static std::mutex lock;
		std::lock_guard<std::mutex> guard(lock);
		return std::regex(pattern);
	}
};

struct GroupMatch {
	std::string text;
	size_t position = 0;
	const std::string &str() const {
		return text;
	}
	operator std::string() const {
		return text;
	}
};
struct Match {
	std::vector<GroupMatch> groups;
	GroupMatch &operator[](size_t i) {
		return groups.at(i);
	}
	std::string str(size_t i) {
		return groups.at(i).text;
	}
	size_t position(size_t i) {
		return groups.at(i).position;
	}
	size_t length(size_t i) {
		return groups.at(i).text.size();
	}
};
inline bool Fill(bool found, const std::smatch &m, Match &out) {
	out.groups.clear();
	for (size_t i = 0; i < m.size(); i++) {
		out.groups.push_back({m.str(i), static_cast<size_t>(m.position(i))});
	}
	return found;
}
inline bool RegexSearch(const std::string &input, Match &match, const Regex &regex) {
	std::smatch m;
	return Fill(std::regex_search(input, m, regex), m, match);
}
inline bool RegexMatch(const std::string &input, Match &match, const Regex &regex) {
	std::smatch m;
	return Fill(std::regex_match(input, m, regex), m, match);
}
inline bool RegexMatch(const char *start, const char *end, Match &match, const Regex &regex) {
	return RegexMatch(std::string(start, end), match, regex);
}
inline bool RegexMatch(const std::string &input, const Regex &regex) {
	return std::regex_match(input, regex);
}
inline std::vector<Match> RegexFindAll(const std::string &input, const Regex &regex) {
	std::vector<Match> out;
	for (std::sregex_iterator it(input.begin(), input.end(), regex), end; it != end; ++it) {
		out.emplace_back();
		Fill(true, *it, out.back());
	}
	return out;
}
} // namespace duckdb_re2
