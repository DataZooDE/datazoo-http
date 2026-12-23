#include "datazoo/http/pool.hpp"

#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
#define DATAZOO_LEAK_CHECK
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define DATAZOO_LEAK_CHECK
#endif
#endif
#ifdef DATAZOO_LEAK_CHECK
#include <sanitizer/lsan_interface.h>
#endif

namespace datazoo {
namespace http {

namespace {
int64_t ProcessId() {
#ifdef _WIN32
	return _getpid();
#else
	return getpid();
#endif
}
} // namespace

ConnectionPool::ConnectionPool(Limits limits_p, std::function<int64_t()> process_p)
    : limits(limits_p), process(process_p ? std::move(process_p) : ProcessId), owner(process()) {
}

ConnectionPool::~ConnectionPool() {
	ForgetParent();
}

void ConnectionPool::ForgetParent() {
	const auto now = process();
	if (now == owner) {
		return;
	}
	owner = now;
	for (auto &list : idle) {
		for (auto &entry : list.second) {
			auto parents = entry.lease.connection.release(); // leaked on purpose: closing it would end the parent's TLS session
#ifdef DATAZOO_LEAK_CHECK
			__lsan_ignore_object(parents);
#else
			(void)parents;
#endif
		}
	}
	idle.clear();
	count = 0;
}

std::vector<ConnectionPool::Lease> ConnectionPool::DropOld(TimePoint now) {
	std::vector<Lease> out;
	for (auto it = idle.begin(); it != idle.end();) {
		auto &list = it->second;
		for (size_t i = 0; i < list.size();) {
			if (now - list[i].since > limits.idle_time || now - list[i].lease.opened > limits.lifetime) {
				out.push_back(std::move(list[i].lease));
				list.erase(list.begin() + static_cast<std::ptrdiff_t>(i));
				count--;
			} else {
				i++;
			}
		}
		it = list.empty() ? idle.erase(it) : std::next(it);
	}
	return out;
}

ConnectionPool::Lease ConnectionPool::Take(const std::string &key, TimePoint now) {
	std::vector<Lease> old; // destroyed after the lock is released
	Lease found;
	std::lock_guard<std::mutex> guard(lock);
	ForgetParent();
	old = DropOld(now);
	auto it = idle.find(key);
	if (it != idle.end()) {
		found = std::move(it->second.back().lease); // the youngest: least likely to be closed by the site
		it->second.pop_back();
		count--;
		if (it->second.empty()) {
			idle.erase(it);
		}
	}
	return found;
}

void ConnectionPool::Return(const std::string &key, Lease lease, TimePoint now) {
	std::vector<Lease> old;
	Lease unwanted;
	std::lock_guard<std::mutex> guard(lock);
	ForgetParent();
	old = DropOld(now);
	if (count >= limits.idle_connections || now - lease.opened > limits.lifetime) {
		unwanted = std::move(lease);
		return;
	}
	idle[key].push_back({std::move(lease), now});
	count++;
}

size_t ConnectionPool::Idle() {
	std::lock_guard<std::mutex> guard(lock);
	return count;
}

} // namespace http
} // namespace datazoo
