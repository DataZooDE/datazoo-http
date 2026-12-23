#include "json.hpp"

#include <algorithm>

namespace datazoo {
namespace oauth2 {

namespace {
class Reader {
public:
	explicit Reader(const std::string &text) : text(text) {
	}

	bool Document(JsonFields &out) {
		Space();
		if (!Take('{') || !Members(&out, 0)) {
			return false;
		}
		Space();
		return at == text.size();
	}

private:
	static constexpr int kDepth = 32;
	const std::string &text;
	size_t at = 0;

	bool More() const {
		return at < text.size();
	}
	bool Take(char c) {
		if (More() && text[at] == c) {
			at++;
			return true;
		}
		return false;
	}
	bool Word(const char *word) {
		const std::string w(word);
		if (text.compare(at, w.size(), w) != 0) {
			return false;
		}
		at += w.size();
		return true;
	}
	void Space() {
		while (More() && (text[at] == ' ' || text[at] == '\t' || text[at] == '\n' || text[at] == '\r')) {
			at++;
		}
	}

	//! After the '{'. `out` only for the outermost object.
	bool Members(JsonFields *out, int depth) {
		Space();
		if (Take('}')) {
			return true;
		}
		do {
			std::string name;
			JsonField field;
			Space();
			if (!Take('"') || !String(name)) {
				return false;
			}
			Space();
			if (!Take(':') || !Value(field, depth)) {
				return false;
			}
			if (out && !out->emplace(std::move(name), std::move(field)).second) {
				return false;
			}
			Space();
		} while (Take(','));
		return Take('}');
	}

	//! After the '['.
	bool Elements(JsonField &out, int depth) {
		Space();
		if (Take(']')) {
			return true;
		}
		for (bool first = true; first || Take(','); first = false) {
			JsonField element;
			if (!Value(element, depth)) {
				return false;
			}
			if (first && element.kind == JsonField::NUMBER) {
				out.number = element.number;
			}
			Space();
		}
		return Take(']');
	}

	bool Value(JsonField &out, int depth) {
		Space();
		if (Take('"')) {
			out.kind = JsonField::STRING;
			return String(out.text);
		}
		if (Take('{')) {
			return depth < kDepth && Members(nullptr, depth + 1);
		}
		if (Take('[')) {
			return depth < kDepth && Elements(out, depth + 1);
		}
		if (Word("true") || Word("false") || Word("null")) {
			return true;
		}
		out.kind = JsonField::NUMBER;
		return Number(out.number);
	}

	bool Digit(int &digit) {
		if (!More() || text[at] < '0' || text[at] > '9') {
			return false;
		}
		digit = text[at++] - '0';
		return true;
	}

	//! By hand: strtod depends on the locale. Exact enough for lifetimes and error numbers.
	bool Number(double &out) {
		const bool negative = Take('-');
		int digit;
		const bool leading_zero = More() && text[at] == '0';
		if (!Digit(digit)) {
			return false;
		}
		out = digit;
		while (Digit(digit)) {
			if (leading_zero) {
				return false;
			}
			out = out * 10 + digit;
		}
		if (Take('.')) {
			double place = 0.1;
			if (!Digit(digit)) {
				return false;
			}
			do {
				out += digit * place;
				place /= 10;
			} while (Digit(digit));
		}
		if (Take('e') || Take('E')) {
			const bool down = Take('-');
			if (!down) {
				Take('+');
			}
			if (!Digit(digit)) {
				return false;
			}
			int exponent = 0;
			do {
				exponent = std::min(exponent * 10 + digit, 400);
			} while (Digit(digit));
			for (; exponent > 0; exponent--) {
				out = down ? out / 10 : out * 10;
			}
		}
		out = negative ? -out : out;
		return true;
	}

	bool Hex4(uint32_t &out) {
		out = 0;
		for (int i = 0; i < 4; i++) {
			if (!More()) {
				return false;
			}
			const char c = text[at++];
			const int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
			if (digit < 0) {
				return false;
			}
			out = out * 16 + static_cast<uint32_t>(digit);
		}
		return true;
	}

	static void AppendUtf8(uint32_t c, std::string &out) {
		if (c < 0x80) {
			out += static_cast<char>(c);
		} else if (c < 0x800) {
			out += {static_cast<char>(0xC0 | c >> 6), static_cast<char>(0x80 | (c & 63))};
		} else if (c < 0x10000) {
			out += {static_cast<char>(0xE0 | c >> 12), static_cast<char>(0x80 | (c >> 6 & 63)), static_cast<char>(0x80 | (c & 63))};
		} else {
			out += {static_cast<char>(0xF0 | c >> 18), static_cast<char>(0x80 | (c >> 12 & 63)), static_cast<char>(0x80 | (c >> 6 & 63)),
			        static_cast<char>(0x80 | (c & 63))};
		}
	}

	//! After the opening quote.
	bool String(std::string &out) {
		while (More()) {
			const char c = text[at++];
			if (c == '"') {
				return true;
			}
			if (static_cast<unsigned char>(c) < 0x20) {
				return false;
			}
			if (c != '\\') {
				out += c;
				continue;
			}
			if (!More()) {
				return false;
			}
			const char escape = text[at++];
			const std::string from = "\"\\/bfnrt", to = "\"\\/\b\f\n\r\t";
			const auto known = from.find(escape);
			if (known != std::string::npos) {
				out += to[known];
				continue;
			}
			uint32_t code, low;
			if (escape != 'u' || !Hex4(code) || (code >= 0xDC00 && code < 0xE000)) {
				return false;
			}
			if (code >= 0xD800 && code < 0xDC00) {
				if (!Take('\\') || !Take('u') || !Hex4(low) || low < 0xDC00 || low >= 0xE000) {
					return false;
				}
				code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
			}
			AppendUtf8(code, out);
		}
		return false;
	}
};
} // namespace

bool ReadJsonObject(const std::string &text, JsonFields &out) {
	out.clear();
	if (!Reader(text).Document(out)) {
		out.clear();
		return false;
	}
	return true;
}

} // namespace oauth2
} // namespace datazoo
