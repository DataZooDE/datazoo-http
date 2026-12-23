#pragma once
// Idle connections, process-wide.
#include "datazoo/http/transport.hpp"

#include <map>
#include <mutex>

namespace datazoo {
namespace http {

class ConnectionPool {
public:
	struct Limits {
		size_t idle_connections = 64;
		std::chrono::milliseconds idle_time {30000};
		std::chrono::milliseconds lifetime {300000}; // a changed address or trust store is noticed then
	};
	struct Lease {
		std::unique_ptr<Connection> connection;
		TimePoint opened;
	};

	//! `process`: the id of this process; for tests.
	explicit ConnectionPool(Limits limits, std::function<int64_t()> process = nullptr);
	ConnectionPool() : ConnectionPool(Limits()) {
	}
	~ConnectionPool();

	//! An idle connection for exactly this key, or an empty lease.
	Lease Take(const std::string &key, TimePoint now);
	void Return(const std::string &key, Lease lease, TimePoint now);
	size_t Idle();

private:
	struct Entry {
		Lease lease;
		TimePoint since;
	};
	//! Takes out what is too old. The caller destroys it outside the lock.
	std::vector<Lease> DropOld(TimePoint now);
	//! After a fork: the parent's connections are neither used nor closed.
	void ForgetParent();

	Limits limits;
	std::function<int64_t()> process;
	int64_t owner;
	std::mutex lock;
	std::map<std::string, std::vector<Entry>> idle;
	size_t count = 0;
};

} // namespace http
} // namespace datazoo
