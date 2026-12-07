// Shared option handling for the example programs: each setting can be given
// as "--turn-host value" on the command line or as TURN_HOST in the
// environment. Prefer the environment for credentials and passwords, since
// command lines are visible to other processes.
#pragma once

#include "TurnTlsTunnel.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

inline std::string option(int argc, char **argv, const std::string &name,
                          const std::string &fallback = "") {
	for (int i = 1; i + 1 < argc; ++i)
		if (argv[i] == "--" + name)
			return argv[i + 1];

	std::string env = name; // "turn-host" -> "TURN_HOST"
	std::transform(env.begin(), env.end(), env.begin(), [](unsigned char c) {
		return c == '-' ? '_' : static_cast<char>(std::toupper(c));
	});
	const char *value = std::getenv(env.c_str());
	return value && *value ? value : fallback;
}

inline TurnTlsTunnel::Options tunnelOptions(int argc, char **argv) {
	TurnTlsTunnel::Options options;
	options.host = option(argc, argv, "turn-host", "global.relay.metered.ca");
	const std::string port = option(argc, argv, "turn-port", "443");
	size_t parsed = 0;
	int portNumber = 0;
	try {
		portNumber = std::stoi(port, &parsed);
	} catch (const std::exception &) {
	}
	if (parsed != port.size() || portNumber < 1 || portNumber > 65535)
		throw std::invalid_argument("invalid TURN port: " + port);
	options.port = static_cast<uint16_t>(portNumber);
	options.proxy = option(argc, argv, "turn-proxy");
	options.proxyUsername = option(argc, argv, "turn-proxy-username");
	options.proxyPassword = option(argc, argv, "turn-proxy-password");
	options.proxyUseDefaultCredentials = option(argc, argv, "turn-proxy-sso") == "1";
	options.caFile = option(argc, argv, "turn-ca-file");
	options.verbose = option(argc, argv, "turn-verbose") == "1";
	options.log = [](const std::string &message) { std::cout << "[tunnel] " + message + "\n" << std::flush; };
	return options;
}
