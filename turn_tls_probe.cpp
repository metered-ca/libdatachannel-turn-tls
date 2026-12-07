// turn-tls-probe: checks the path to the TURN server's TLS port without
// needing a TURN credential or libdatachannel.
//
// It starts the tunnel, connects to it like an ICE agent would, and sends an
// unauthenticated TURN Allocate request. A TURN server answers that with a
// 401 error carrying its realm, so "401" here means: the proxy (if any) let
// us through, the TLS handshake and certificate validation succeeded, and a
// TURN server is answering on the other side.
#include "options.h"

#include <cstdint>
#include <cstdio>
#include <exception>
#include <random>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using Socket = SOCKET;
#define closeSocket closesocket
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using Socket = int;
#define closeSocket close
#endif

static bool readExact(Socket s, uint8_t *data, size_t size) {
	for (size_t done = 0; done < size;) {
		const auto n =
		    recv(s, reinterpret_cast<char *>(data + done), static_cast<int>(size - done), 0);
		if (n <= 0)
			return false;
		done += static_cast<size_t>(n);
	}
	return true;
}

static int run(int argc, char **argv) {
	auto options = tunnelOptions(argc, argv);
	TurnTlsTunnel tunnel(options);
	tunnel.start();

	Socket s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = htons(tunnel.localPort());
	if (connect(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
		std::fprintf(stderr, "cannot connect to the local tunnel port\n");
		return 1;
	}
#ifdef _WIN32
	DWORD timeout = 20000;
#else
	timeval timeout{20, 0};
#endif
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeout),
	           sizeof(timeout));

	// STUN header (RFC 8489): type Allocate request, length 8, magic cookie,
	// 96-bit transaction id; then REQUESTED-TRANSPORT = UDP (RFC 8656).
	std::vector<uint8_t> request = {0x00, 0x03, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42};
	std::random_device random;
	for (int i = 0; i < 12; ++i)
		request.push_back(static_cast<uint8_t>(random()));
	const uint8_t requestedTransport[] = {0x00, 0x19, 0x00, 0x04, 17, 0, 0, 0};
	request.insert(request.end(), std::begin(requestedTransport), std::end(requestedTransport));
	send(s, reinterpret_cast<const char *>(request.data()), static_cast<int>(request.size()), 0);

	uint8_t header[20];
	if (!readExact(s, header, sizeof(header))) {
		std::printf("FAIL: no TURN response (see the [tunnel] lines above for the reason)\n");
		return 1;
	}
	std::vector<uint8_t> body(static_cast<size_t>(header[2]) << 8 | header[3]);
	if (!body.empty() && !readExact(s, body.data(), body.size())) {
		std::printf("FAIL: truncated TURN response\n");
		return 1;
	}
	closeSocket(s);

	int errorCode = 0;
	std::string realm;
	for (size_t i = 0; i + 4 <= body.size();) {
		const unsigned type = body[i] << 8 | body[i + 1];
		const size_t length = static_cast<size_t>(body[i + 2]) << 8 | body[i + 3];
		if (i + 4 + length > body.size())
			break;
		const uint8_t *value = body.data() + i + 4;
		if (type == 0x0009 && length >= 4) // ERROR-CODE
			errorCode = (value[2] & 0x07) * 100 + value[3];
		if (type == 0x0014) // REALM
			realm.assign(reinterpret_cast<const char *>(value), length);
		i += 4 + ((length + 3) & ~size_t(3)); // attributes are padded to 4 bytes
	}

	const unsigned messageType = header[0] << 8 | header[1];
	const bool ok = messageType == 0x0113 && errorCode == 401;
	std::printf("%s: TURN response type 0x%04x, error %d, realm \"%s\" from %s:%u\n",
	            ok ? "OK" : "FAIL", messageType, errorCode, realm.c_str(), options.host.c_str(),
	            static_cast<unsigned>(options.port));
	return ok ? 0 : 1;
}

int main(int argc, char **argv) {
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		std::fprintf(stderr, "FAIL: %s\n", e.what());
		return 1;
	}
}
