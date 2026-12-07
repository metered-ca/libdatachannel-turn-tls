// Tests for TurnTlsTunnel against an in-process TLS echo server that uses a
// certificate generated at start-up (valid for "localhost" only).
#include "TurnTlsTunnel.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace std::chrono_literals;

static int failures = 0;
#define CHECK(condition)                                                                       \
	do {                                                                                       \
		if (!(condition)) {                                                                    \
			std::cout << "    CHECK FAILED line " << __LINE__ << ": " #condition "\n";         \
			++failures;                                                                        \
		}                                                                                      \
	} while (0)

// ---- TLS echo server -------------------------------------------------------

class TlsEchoServer {
public:
	explicit TlsEchoServer(const std::string &certPath) {
		EVP_PKEY *key = EVP_RSA_gen(2048);
		X509 *cert = X509_new();
		ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
		X509_gmtime_adj(X509_getm_notBefore(cert), -60);
		X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
		X509_set_pubkey(cert, key);
		X509_NAME *name = X509_get_subject_name(cert);
		X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
		                           reinterpret_cast<const unsigned char *>("localhost"), -1, -1, 0);
		X509_set_issuer_name(cert, name);
		X509_EXTENSION *san =
		    X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, "DNS:localhost");
		X509_add_ext(cert, san, -1);
		X509_EXTENSION_free(san);
		X509_sign(cert, key, EVP_sha256());

		FILE *file = std::fopen(certPath.c_str(), "w");
		PEM_write_X509(file, cert);
		std::fclose(file);

		mContext = SSL_CTX_new(TLS_server_method());
		SSL_CTX_use_certificate(mContext, cert);
		SSL_CTX_use_PrivateKey(mContext, key);
		X509_free(cert);
		EVP_PKEY_free(key);

		mListener = socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t len = sizeof(addr);
		bind(mListener, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
		listen(mListener, 16);
		getsockname(mListener, reinterpret_cast<sockaddr *>(&addr), &len);
		mPort = ntohs(addr.sin_port);
		mThread = std::thread([this] { run(); });
	}

	~TlsEchoServer() {
		mStop = true;
		mThread.join();
		close(mListener);
		SSL_CTX_free(mContext);
	}

	uint16_t port() const { return mPort; }
	int handshakes() const { return mHandshakes; }
	// Number of connections the server has seen closed by the client.
	int peerCloses() const { return mPeerCloses; }

private:
	// Echoes until the client closes. The payload "CLOSE" makes the server
	// close the connection instead, to test upstream-initiated close.
	void run() {
		while (!mStop) {
			pollfd fd{mListener, POLLIN, 0};
			if (poll(&fd, 1, 50) <= 0)
				continue;
			int client = accept(mListener, nullptr, nullptr);
			if (client < 0)
				continue;
			SSL *ssl = SSL_new(mContext);
			SSL_set_fd(ssl, client);
			if (SSL_accept(ssl) == 1) {
				++mHandshakes;
				char buffer[4096];
				for (;;) {
					int n = SSL_read(ssl, buffer, sizeof(buffer));
					if (n <= 0) {
						++mPeerCloses;
						break;
					}
					if (n == 5 && std::memcmp(buffer, "CLOSE", 5) == 0)
						break;
					SSL_write(ssl, buffer, n);
				}
				SSL_shutdown(ssl);
			}
			SSL_free(ssl);
			close(client);
		}
	}

	SSL_CTX *mContext;
	int mListener;
	uint16_t mPort;
	std::atomic<bool> mStop{false};
	std::atomic<int> mHandshakes{0};
	std::atomic<int> mPeerCloses{0};
	std::thread mThread;
};

// ---- helpers -----------------------------------------------------------------

struct Log {
	std::mutex mutex;
	std::string text;
	std::function<void(const std::string &)> sink() {
		return [this](const std::string &line) {
			std::lock_guard<std::mutex> lock(mutex);
			text += line + "\n";
		};
	}
	bool contains(const std::string &needle) {
		std::lock_guard<std::mutex> lock(mutex);
		return text.find(needle) != std::string::npos;
	}
};

static int connectLocal(uint16_t port) {
	int s = socket(AF_INET, SOCK_STREAM, 0);
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(port);
	if (connect(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
		close(s);
		return -1;
	}
	return s;
}

// Reads until `size` bytes arrived, the peer closed (returns what was read),
// or the timeout expired (returns -1).
static long readFor(int s, char *data, size_t size, std::chrono::milliseconds timeout) {
	size_t done = 0;
	const auto deadline = std::chrono::steady_clock::now() + timeout;
	while (done < size) {
		const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
		    deadline - std::chrono::steady_clock::now());
		pollfd fd{s, POLLIN, 0};
		if (left.count() <= 0 || poll(&fd, 1, static_cast<int>(left.count())) <= 0)
			return -1;
		const auto n = recv(s, data + done, size - done, 0);
		if (n <= 0)
			return static_cast<long>(done);
		done += static_cast<size_t>(n);
	}
	return static_cast<long>(done);
}

// True when the peer closes the socket (EOF) within the timeout.
static bool closedWithin(int s, std::chrono::milliseconds timeout) {
	char byte;
	return readFor(s, &byte, 1, timeout) == 0;
}

template <typename Predicate> static bool eventually(Predicate predicate) {
	for (int i = 0; i < 100; ++i) {
		if (predicate())
			return true;
		std::this_thread::sleep_for(50ms);
	}
	return false;
}

// ---- tests ---------------------------------------------------------------------

int main() {
	signal(SIGPIPE, SIG_IGN);
	const std::string certPath = "tunnel_test_cert.pem";
	TlsEchoServer server(certPath);

	auto options = [&](Log &log) {
		TurnTlsTunnel::Options o;
		o.host = "localhost";
		o.port = server.port();
		o.caFile = certPath;
		o.connectTimeoutMs = 5000;
		o.log = log.sink();
		return o;
	};
	auto run = [](const char *name, const std::function<void()> &test) {
		const int before = failures;
		test();
		std::cout << (failures == before ? "PASS  " : "FAIL  ") << name << "\n";
	};

	run("bytes are echoed through TLS in both directions", [&] {
		Log log;
		TurnTlsTunnel tunnel(options(log));
		tunnel.start();
		CHECK(tunnel.localPort() != 0);
		int s = connectLocal(tunnel.localPort());
		CHECK(s >= 0);

		// Larger than the tunnel's 16 KiB buffers and the TLS record size.
		std::vector<char> sent(200000), received(sent.size());
		for (size_t i = 0; i < sent.size(); ++i)
			sent[i] = static_cast<char>(i * 31 + i / 251);
		std::thread writer([&] { send(s, sent.data(), sent.size(), 0); });
		const long got = readFor(s, received.data(), received.size(), 10s);
		CHECK(got == static_cast<long>(sent.size()));
		if (got != static_cast<long>(sent.size()))
			shutdown(s, SHUT_RDWR); // unblock the writer so a failure does not hang
		writer.join();
		CHECK(sent == received);
		CHECK(log.contains("established"));
		close(s);
	});

	run("each local connection gets its own upstream connection", [&] {
		Log log;
		TurnTlsTunnel tunnel(options(log));
		tunnel.start();
		const int before = server.handshakes();
		int a = connectLocal(tunnel.localPort());
		char reply[1];
		send(a, "a", 1, 0);
		CHECK(readFor(a, reply, 1, 5s) == 1 && reply[0] == 'a');
		close(a);
		// The echo server handles one connection at a time.
		int b = connectLocal(tunnel.localPort());
		send(b, "b", 1, 0);
		CHECK(readFor(b, reply, 1, 5s) == 1 && reply[0] == 'b');
		close(b);
		CHECK(eventually([&] { return server.handshakes() == before + 2; }));
	});

	run("upstream close closes the local connection", [&] {
		Log log;
		TurnTlsTunnel tunnel(options(log));
		tunnel.start();
		int s = connectLocal(tunnel.localPort());
		send(s, "CLOSE", 5, 0);
		CHECK(closedWithin(s, 5s));
		CHECK(log.contains("closed by the server or proxy"));
		close(s);
	});

	run("local close closes the upstream connection", [&] {
		Log log;
		TurnTlsTunnel tunnel(options(log));
		tunnel.start();
		const int before = server.peerCloses();
		int s = connectLocal(tunnel.localPort());
		char reply[4];
		send(s, "ping", 4, 0);
		CHECK(readFor(s, reply, 4, 5s) == 4);
		close(s);
		CHECK(eventually([&] { return server.peerCloses() == before + 1; }));
		CHECK(log.contains("closed by the ICE agent"));
	});

	run("stop() closes open connections and returns promptly", [&] {
		Log log;
		TurnTlsTunnel tunnel(options(log));
		tunnel.start();
		const int before = server.peerCloses();
		int s = connectLocal(tunnel.localPort());
		char reply[4];
		send(s, "ping", 4, 0);
		CHECK(readFor(s, reply, 4, 5s) == 4);
		const auto started = std::chrono::steady_clock::now();
		tunnel.stop();
		CHECK(std::chrono::steady_clock::now() - started < 2s);
		CHECK(closedWithin(s, 2s));
		CHECK(eventually([&] { return server.peerCloses() == before + 1; }));
		CHECK(connectLocal(tunnel.localPort()) < 0); // the listener is gone
		close(s);
	});

	run("upstream connection refused closes the local connection", [&] {
		// Find a port with nothing listening on it.
		int placeholder = socket(AF_INET, SOCK_STREAM, 0);
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		socklen_t len = sizeof(addr);
		bind(placeholder, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
		getsockname(placeholder, reinterpret_cast<sockaddr *>(&addr), &len);
		close(placeholder);

		Log log;
		auto o = options(log);
		o.port = ntohs(addr.sin_port);
		TurnTlsTunnel tunnel(o);
		tunnel.start();
		int s = connectLocal(tunnel.localPort());
		CHECK(closedWithin(s, 10s));
		CHECK(log.contains("failed"));
		CHECK(!log.contains("established"));
		close(s);
	});

	run("untrusted certificate fails closed", [&] {
		Log log;
		auto o = options(log);
		o.caFile.clear(); // default trust store does not know the test certificate
		TurnTlsTunnel tunnel(o);
		tunnel.start();
		int s = connectLocal(tunnel.localPort());
		send(s, "ping", 4, 0);
		CHECK(closedWithin(s, 10s)); // closed without echoing anything
		CHECK(log.contains("failed"));
		CHECK(!log.contains("established"));
		close(s);
	});

	run("certificate hostname mismatch fails closed", [&] {
		Log log;
		auto o = options(log);
		o.host = "127.0.0.1"; // same server, but the certificate only names "localhost"
		TurnTlsTunnel tunnel(o);
		tunnel.start();
		int s = connectLocal(tunnel.localPort());
		send(s, "ping", 4, 0);
		CHECK(closedWithin(s, 10s));
		CHECK(log.contains("failed"));
		CHECK(!log.contains("established"));
		close(s);
	});

	run("a host that could alter the URL is rejected", [&] {
		bool thrown = false;
		try {
			TurnTlsTunnel::Options o;
			o.host = "example.com/@evil.example";
			TurnTlsTunnel tunnel(o);
		} catch (const std::invalid_argument &) {
			thrown = true;
		}
		CHECK(thrown);
	});

	std::remove(certPath.c_str());
	std::cout << (failures ? "FAILED" : "ALL PASSED") << "\n";
	return failures ? 1 : 0;
}
