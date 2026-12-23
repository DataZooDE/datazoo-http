#pragma once
#include <mutex>
#include <string>
#include <vector>

namespace datazoo {
namespace http {

//! Removes live secrets from any text: as they are, percent-encoded, JSON-escaped and base64-encoded. Thread-safe.
class Redactor {
public:
	//! At most this many secrets are kept; the oldest go first.
	explicit Redactor(size_t capacity = 512) : capacity(capacity) {
	}
	//! Secrets under 4 characters are not kept: replacing them would garble any text.
	void Add(const std::string &secret);
	std::string Redact(std::string text) const;

private:
	size_t capacity;
	mutable std::mutex lock;
	std::vector<std::string> secrets;
};

std::string PercentEncode(const std::string &text);
std::string JsonEscape(const std::string &text);
std::string Base64Encode(const std::string &data);

} // namespace http
} // namespace datazoo
