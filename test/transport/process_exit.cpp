// A program of its own: OpenSSL must stay usable until the process is gone. A worker may still be in it when the program ends, for
// example after the site closed the connection right after the request. OpenSSL 1.1 to 3 clean up at exit, underneath the worker:
// about one of ten programs that ended in that moment crashed. OpenSSL 4 does not clean up any more.
#include "datazoo/http/httplib_transport.hpp"

#include <cstdio>
#include <cstdlib>
#include <openssl/evp.h>
#include <openssl/ssl.h>

static void AfterOpenSSL() {
	const bool usable = OPENSSL_init_ssl(0, nullptr) == 1;
	std::fputs(usable ? "OpenSSL is usable\n" : "OpenSSL has cleaned up while a request may still use it\n", stderr);
	std::fflush(stderr);
	std::_Exit(usable ? 0 : 1);
}

int main() {
	std::atexit(AfterOpenSSL); // the first one registered runs last
	// somebody else in the program uses OpenSSL before the first request
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int size = 0;
	if (EVP_Digest("x", 1, digest, &size, EVP_sha256(), nullptr) != 1 || OPENSSL_init_ssl(0, nullptr) != 1) {
		return 2;
	}
	datazoo::http::HttplibTransport transport({});
	return 0;
}
