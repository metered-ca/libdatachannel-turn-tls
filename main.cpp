// turn-tls-demo: two libdatachannel PeerConnections in one process, forced to
// relay through a TURN server, with the TURN connection carried over TLS by
// TurnTlsTunnel. One side sends datagrams on an unreliable, unordered data
// channel and the other echoes them back.
//
// In a real application the two peers are on different machines and exchange
// descriptions and candidates through your signalling channel; everything
// else is the same.
#include "TurnTlsTunnel.h"
#include "options.h"

#include <rtc/rtc.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

using Clock = std::chrono::steady_clock;

static void printSelectedPair(const char *name, rtc::PeerConnection &pc) {
	rtc::Candidate local, remote;
	if (!pc.getSelectedCandidatePair(&local, &remote)) {
		std::cout << name << ": no selected candidate pair\n";
		return;
	}
	std::cout << name << " selected pair:\n  local:  " << std::string(local)
	          << "\n  remote: " << std::string(remote) << "\n";
}

static int run(int argc, char **argv) {
	const std::string username = option(argc, argv, "turn-username");
	const std::string credential = option(argc, argv, "turn-credential");
	if (username.empty() || credential.empty()) {
		std::cerr << "Set TURN_USERNAME and TURN_CREDENTIAL (see README.md).\n";
		return 2;
	}
	const int datagrams = 10;

	rtc::InitLogger(rtc::LogLevel::Warning);

	// 1. Start the tunnel. It is declared first so that it outlives the peer
	//    connections: their TURN allocations end when the tunnel stops.
	TurnTlsTunnel tunnel(tunnelOptions(argc, argv));
	tunnel.start();
	std::cout << "Tunnel listening on 127.0.0.1:" << tunnel.localPort() << "\n";

	// 2. Point libdatachannel at the tunnel as a plain TURN-over-TCP server.
	//    This is the equivalent of the ICE server URL
	//        turn:127.0.0.1:<port>?transport=tcp
	//    Do not set config.proxyServer: the tunnel does the proxying, and
	//    libnice would otherwise try to reach 127.0.0.1 through the proxy.
	rtc::Configuration config;
	config.iceServers.emplace_back("127.0.0.1", tunnel.localPort(), username, credential,
	                               rtc::IceServer::RelayType::TurnTcp);
	config.iceTransportPolicy = rtc::TransportPolicy::Relay; // relay candidates only

	// State shared with the callbacks, declared before the peer connections so
	// that it is still alive while they shut down.
	std::mutex mutex;
	std::condition_variable changed;
	bool open = false, failed = false;
	std::shared_ptr<rtc::DataChannel> answererChannel;
	int echoed = 0;
	std::map<uint32_t, Clock::time_point> sentAt;

	auto offerer = std::make_shared<rtc::PeerConnection>(config);
	auto answerer = std::make_shared<rtc::PeerConnection>(config);

	// 3. Signalling, done here with direct calls.
	auto connect = [&](const char *name, std::shared_ptr<rtc::PeerConnection> from,
	                  std::weak_ptr<rtc::PeerConnection> weakTo) {
		auto candidates = std::make_shared<std::atomic<int>>(0);
		from->onLocalDescription([weakTo](rtc::Description description) {
			if (auto to = weakTo.lock())
				to->setRemoteDescription(std::move(description));
		});
		from->onLocalCandidate([name, weakTo, candidates](rtc::Candidate candidate) {
			std::cout << name << " candidate: " << std::string(candidate) << "\n";
			++*candidates;
			if (auto to = weakTo.lock())
				to->addRemoteCandidate(std::move(candidate));
		});
		from->onStateChange([name](rtc::PeerConnection::State state) {
			std::cout << name << " state: " << state << "\n";
		});
		from->onGatheringStateChange([&, name, candidates](
		                                 rtc::PeerConnection::GatheringState state) {
			if (state == rtc::PeerConnection::GatheringState::Complete && *candidates == 0) {
				std::cout << name << ": no relay candidate was gathered. Check the [tunnel] "
				             "lines above; if the TLS connection was established, check the "
				             "TURN username and credential.\n";
				std::lock_guard<std::mutex> lock(mutex);
				failed = true;
				changed.notify_all();
			}
		});
	};
	connect("offerer", offerer, answerer);
	connect("answerer", answerer, offerer);

	// 4. The answerer echoes every datagram it receives.
	answerer->onDataChannel([&](std::shared_ptr<rtc::DataChannel> channel) {
		answererChannel = channel;
		std::weak_ptr<rtc::DataChannel> weak = channel;
		channel->onMessage([weak](rtc::message_variant message) {
			if (auto channel = weak.lock())
				channel->send(std::move(message));
		});
	});

	// 5. An unreliable, unordered channel: datagram semantics, like UDP.
	rtc::DataChannelInit init;
	init.reliability.unordered = true;
	init.reliability.maxRetransmits = 0;
	auto channel = offerer->createDataChannel("datagrams", init);
	channel->onOpen([&] {
		std::lock_guard<std::mutex> lock(mutex);
		open = true;
		changed.notify_all();
	});
	channel->onMessage([&](rtc::message_variant message) {
		const auto *data = std::get_if<rtc::binary>(&message);
		if (!data || data->size() < sizeof(uint32_t))
			return;
		uint32_t sequence;
		std::memcpy(&sequence, data->data(), sizeof(sequence));
		std::lock_guard<std::mutex> lock(mutex);
		const auto sent = sentAt.find(sequence);
		if (sent == sentAt.end())
			return;
		const auto rtt =
		    std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - sent->second);
		std::cout << "echo of datagram " << sequence << " (" << data->size() << " bytes) after "
		          << rtt.count() << " ms\n";
		++echoed;
		changed.notify_all();
	});

	{
		std::unique_lock<std::mutex> lock(mutex);
		changed.wait_for(lock, std::chrono::seconds(30), [&] { return open || failed; });
		if (!open) {
			std::cout << "FAIL: the data channel did not open\n";
			return 1;
		}
	}

	printSelectedPair("offerer", *offerer);
	printSelectedPair("answerer", *answerer);

	for (uint32_t sequence = 0; sequence < static_cast<uint32_t>(datagrams); ++sequence) {
		rtc::binary datagram(200, std::byte{0});
		std::memcpy(datagram.data(), &sequence, sizeof(sequence));
		{
			std::lock_guard<std::mutex> lock(mutex);
			sentAt[sequence] = Clock::now();
		}
		channel->send(std::move(datagram));
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}

	bool ok;
	{
		// The channel is unreliable, so a lost datagram is not retransmitted.
		std::unique_lock<std::mutex> lock(mutex);
		changed.wait_for(lock, std::chrono::seconds(5), [&] { return echoed == datagrams; });
		ok = echoed > 0;
		std::cout << (ok ? "OK" : "FAIL") << ": " << echoed << "/" << datagrams
		          << " datagrams echoed through the relay\n";
	}

	offerer->close();
	answerer->close();
	return ok ? 0 : 1;
}

int main(int argc, char **argv) {
	try {
		return run(argc, argv);
	} catch (const std::exception &e) {
		std::cerr << "FAIL: " << e.what() << "\n";
		return 1;
	}
}
