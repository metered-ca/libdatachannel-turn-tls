# TURN over TLS (turns:) for libdatachannel and libnice

This example shows how to use TURN over TLS (`turns:`, port 443) from
[libdatachannel](https://github.com/paullouisageneau/libdatachannel) and other
libnice-based WebRTC apps with
[Metered TURN servers](https://www.metered.ca/stun-turn), including through an
HTTP CONNECT proxy that requires authentication.

libnice does not implement TLS for TURN, so a `turns:` ICE server does not work
there on its own. `TurnTlsTunnel`, a small C++17 component built on libcurl,
adds it: it opens the TLS connection to the TURN server, validates the server
certificate, and gives libnice a local TURN-over-TCP address to use.

Tested on Windows and macOS, and the tunnel itself on Linux (see
[Tested configuration](#tested-configuration)). MIT licensed.

## When you need this

Without the tunnel, a `turns:` ICE server shows up in one of these ways:

- A `turns:` ICE server produces no relay candidate, so ICE fails on networks
  that allow only TLS on port 443.
- The TURN server sees no TLS handshake on its TLS port and drops the
  connection.
- A `turns:host:443?transport=tcp` URL connects over plain TCP.
- libdatachannel built with the default libjuice backend logs
  `TURN transports TCP and TLS are not supported with libjuice` and skips the
  server.

| File | What it is |
|------|------------|
| `TurnTlsTunnel.h`, `TurnTlsTunnel.cpp` | The reusable part. A loopback TLS tunnel built on libcurl. Copy these two files into your project. |
| `main.cpp` | `turn-tls-demo`: two `PeerConnection`s, relay-only, exchanging datagrams on an unreliable, unordered data channel. |
| `turn_tls_probe.cpp` | `turn-tls-probe`: checks the proxy and TLS path to the TURN server. Needs no credential and no libdatachannel. |
| `tests/tunnel_test.cpp` | Tests for the tunnel against a local TLS server. |

## Why `turns:` fails with libnice

libnice does not implement TLS for TURN. libdatachannel runs libnice in
RFC 5245 mode
([`icetransport.cpp`](https://github.com/paullouisageneau/libdatachannel/blob/v0.24.6/src/impl/icetransport.cpp#L460-L463)),
and in that mode libnice opens a plain TCP connection for a `turns:` server
([`agent.c`](https://gitlab.freedesktop.org/libnice/libnice/-/blob/0.1.23/agent/agent.c#L2913-2924)).
So with libdatachannel 0.24.6 and libnice 0.1.23, a `turns:` ICE server gets a
TCP connection to the TLS port followed by plain TURN, with no TLS handshake.
The server expects a TLS ClientHello and drops the connection, so no relay
candidate is gathered.

Two related details in libdatachannel:

- Its default ICE backend, libjuice, uses TURN over UDP only and skips TCP and
  TLS servers with the warning quoted above
  ([`icetransport.cpp`](https://github.com/paullouisageneau/libdatachannel/blob/v0.24.6/src/impl/icetransport.cpp#L159-L162)).
  This tunnel is for the libnice build (`-DUSE_NICE=ON`).
- A `?transport=tcp` query after a `turns:` scheme switches that server to
  plain TCP
  ([`configuration.cpp`](https://github.com/paullouisageneau/libdatachannel/blob/v0.24.6/src/configuration.cpp#L55-L67)).

TURN over UDP and TURN over plain TCP work in libnice as they are. Only the TLS
layer is missing, so this example adds it outside the ICE agent:

```
 your process
┌──────────────────────────────────────────────┐
│ libdatachannel / libnice                     │
│   ICE server: turn:127.0.0.1:<port>          │
│               ?transport=tcp                 │
│        │ plain TURN over TCP (loopback)      │
│        ▼                                     │
│ TurnTlsTunnel  (127.0.0.1:<port>)            │
└────────┬─────────────────────────────────────┘
         │ TLS 1.2/1.3, certificate and hostname validated
         │ (optionally inside an HTTP CONNECT proxy tunnel)
         ▼
   global.relay.metered.ca:443   (or a regional hostname)
```

1. `TurnTlsTunnel` listens on `127.0.0.1` on a port chosen by the OS.
2. You give libdatachannel `turn:127.0.0.1:<port>?transport=tcp` with your
   normal TURN username and credential.
3. For every connection libnice opens, the tunnel opens its own TLS connection
   to the TURN hostname, validates the certificate against that hostname, and
   copies bytes in both directions.
4. When either side closes, the tunnel closes the other side. It never
   reconnects on its own: a TURN allocation belongs to its TCP connection, so
   a broken connection has to surface to the ICE agent as a failure.

No special credential is needed: you use your normal Metered TURN username and
credential. TURN authentication does not depend on the address the client
dialled.

## Using the tunnel in your application

```cpp
#include "TurnTlsTunnel.h"
#include <rtc/rtc.hpp>

TurnTlsTunnel::Options options;
options.host = "global.relay.metered.ca";        // always the hostname, never an IP
// options.proxy = "http://proxy.corp.example:8080";
// options.proxyUsername = "..."; options.proxyPassword = "...";
options.log = [](const std::string &line) { /* your logger; called from tunnel threads */ };

TurnTlsTunnel tunnel(options);   // keep it alive as long as the peer connections
tunnel.start();

rtc::Configuration config;
config.iceServers.emplace_back("127.0.0.1", tunnel.localPort(), username, credential,
                               rtc::IceServer::RelayType::TurnTcp);
// Leave config.proxyServer unset (see "Proxies" below).
```

The tunnel runs on its own threads (one accepting, one per connection), so it
does not block your main or game thread. `stop()` and the destructor close
every tunnelled connection and wait for those threads, which can take up to
about a second; call them from a worker thread if that matters.

You can list the tunnel next to the normal UDP entry
(`turn:global.relay.metered.ca:443`), so that ICE can use UDP where the
network allows it and TLS where it does not.

## TURN credentials and region pinning

Create a TURN credential in the Metered dashboard (**TURN Server →
Credentials**), or with the REST API. The API returns the ICE server list for a
credential:

```bash
curl "https://<appname>.metered.live/api/v1/turn/credentials?apiKey=<API_KEY>"
```

Use the `username` and `credential` values from the response. See
[Get TURN Credential](https://www.metered.ca/docs/turn-rest-api/get-credential/)
and [Create TURN Credential](https://www.metered.ca/docs/turn-rest-api/post-create-credential/).
A newly created credential can take up to two minutes to become usable.

To keep traffic in one region, use that region's hostname instead of the
global one. For example, for Japan:

```bash
curl "https://<appname>.metered.live/api/v1/turn/credentials?apiKey=<API_KEY>&region=japan"
```

The response then lists `jp.relay.metered.ca`. Pass that hostname as
`options.host` (or `TURN_HOST`). You can also set the region in the dashboard.
All regional hostnames are listed on the
[TURN Server Regions](https://www.metered.ca/docs/turnserver-guides/turnserver-regions/) page.

Do not put the account secret key in a client application. Fetch credentials
from your back end, or use a credential's own API key.

## Building

Requirements:

- A C++17 compiler and CMake 3.16 or newer.
- libcurl with TLS support.
- For the demo only: libdatachannel **built with `-DUSE_NICE=ON`**.

### Windows x64, Visual Studio 2022

Install libcurl with vcpkg. On Windows the default features give a libcurl
that uses Schannel (Windows certificate store) and SSPI (Negotiate/Kerberos
proxy authentication):

```bat
vcpkg install curl:x64-windows
```

The vcpkg `libdatachannel` port is built with libjuice, not libnice, so use
your own libdatachannel build made with `-DUSE_NICE=ON` and pass its install
prefix:

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 ^
  -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake ^
  -DCMAKE_PREFIX_PATH=C:\path\to\libdatachannel-install
cmake --build build --config Release
```

To build only the tunnel and the probe, add `-DBUILD_DEMO=OFF`. In an existing
Visual Studio project you only need `TurnTlsTunnel.h`,
`TurnTlsTunnel.cpp`, libcurl and `ws2_32.lib`.

If your project links a different libcurl (some engines and frameworks bundle
their own), check
what it supports: at start-up the tunnel logs the libcurl version and whether
NTLM, Negotiate/Kerberos and SSPI are available.

### macOS and Linux

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=/path/to/libdatachannel-install
cmake --build build
```

## Running

Every setting can be an environment variable or a command-line option
(`TURN_HOST` or `--turn-host`). Prefer environment variables for credentials
and passwords.

| Variable | Meaning | Default |
|----------|---------|---------|
| `TURN_HOST` | TURN hostname | `global.relay.metered.ca` |
| `TURN_PORT` | TLS port | `443` |
| `TURN_USERNAME`, `TURN_CREDENTIAL` | TURN credential (demo only) | |
| `TURN_PROXY` | Proxy URL, e.g. `http://proxy.corp.example:8080` | none (direct) |
| `TURN_PROXY_USERNAME`, `TURN_PROXY_PASSWORD` | Proxy credentials | |
| `TURN_PROXY_SSO` | `1` = authenticate to the proxy as the logged-on Windows user | `0` |
| `TURN_CA_FILE` | PEM file of trusted CAs | libcurl default |
| `TURN_VERBOSE` | `1` = log proxy and TLS handshake details | `0` |

First check the path, without a credential:

```text
> turn-tls-probe
[tunnel] libcurl/8.23.0 Schannel zlib/1.4 | proxy auth support: NTLM no, Negotiate/Kerberos yes, SSPI yes
[tunnel] upstream TLS connection to global.relay.metered.ca:443 established
OK: TURN response type 0x0113, error 401, realm "metered.ca" from global.relay.metered.ca:443
```

The 401 is the expected answer to an unauthenticated request. It shows that
the proxy (if any) let the connection through, that the TLS handshake and
certificate validation succeeded, and that a TURN server answered.

Then run the demo:

```text
> set TURN_USERNAME=...
> set TURN_CREDENTIAL=...
> turn-tls-demo
[tunnel] libcurl/8.23.0 Schannel zlib/1.4 | proxy auth support: NTLM no, Negotiate/Kerberos yes, SSPI yes
Tunnel listening on 127.0.0.1:51538
[tunnel] upstream TLS connection to global.relay.metered.ca:443 established
offerer candidate: a=candidate:... typ relay ...
...
offerer selected pair:
  local:  a=candidate:... typ relay ...
  remote: a=candidate:... typ relay ...
echo of datagram 0 (200 bytes) after 41 ms
...
OK: 10/10 datagrams echoed through the relay
```

To use one region, add its hostname, for example
`--turn-host jp.relay.metered.ca`.

## Proxies

Set `options.proxy` to the proxy URL. The tunnel asks the proxy to
`CONNECT <turn-host>:<port>` (port 443 by default) by hostname and then runs TLS to the TURN server
inside that connection, so the proxy sees the destination hostname and
encrypted traffic only.

| Proxy authentication | What to set | Requirement |
|----------------------|-------------|-------------|
| None | `proxy` | |
| Basic, Digest | `proxy`, `proxyUsername`, `proxyPassword` | |
| Negotiate (Kerberos) with an explicit account | `proxy`, `proxyUsername` (`DOMAIN\user`), `proxyPassword` | libcurl with SSPI (Windows) or GSS-API |
| Negotiate (Kerberos) as the logged-on Windows user | `proxy`, `proxyUseDefaultCredentials = true` | libcurl with SSPI |
| NTLM, either way | as for Negotiate | libcurl built with NTLM support; see the note below |

The scheme is negotiated: the tunnel picks the strongest one that both the
proxy and your libcurl build support. Basic authentication is the scheme we
have run; the Negotiate and NTLM rows describe what libcurl provides and have
not been tested by us (see [Tested configuration](#tested-configuration)).

- **NTLM needs a libcurl built for it.** Recent libcurl versions build without
  NTLM unless it is switched on (`-DCURL_ENABLE_NTLM=ON` in libcurl's CMake
  build), and the vcpkg `curl` package (8.23.0 when this was written) does not
  switch it on: its tunnel log line reports `NTLM no`. With that package,
  expect a proxy that offers only `NTLM` to be refused. The tunnel's first
  log line shows what your libcurl supports.
- **Use the proxy's hostname, not its IP address.** Kerberos needs the name
  to find the proxy's service ticket.
- **Leave libdatachannel's `proxyServer` unset.** libnice would apply it to the
  loopback connection to the tunnel. libnice's own proxy support also handles
  Basic authentication only and needs a numeric proxy IP.
- With Basic authentication over an `http://` proxy URL the proxy password is
  sent unencrypted to the proxy, as with any HTTP client.
- **TLS-inspecting proxies.** A proxy that decrypts TLS presents its own
  certificate, so the connection is refused unless your organisation's root CA
  is trusted (it normally is in the Windows certificate store, which a
  Schannel libcurl uses; otherwise set `caFile`). Such a proxy often also
  blocks non-HTTP traffic inside TLS, in which case the relay hostname needs
  an inspection bypass rule.

## FAQ

**Does libdatachannel support TURN over TLS?**
Not on its own. With libjuice, the default backend, only TURN over UDP is
used. With libnice, TURN over TCP works, and a `turns:` server is reached over
plain TCP. This tunnel adds the TLS connection for the libnice build.

**Why does the same `turns:` URL work in a browser?**
Browsers ship their own WebRTC stacks, which implement TLS for TURN. libnice
does not.

**Can I use it with the default libjuice build?**
No. libjuice skips TCP and TLS TURN servers, so build libdatachannel with
`-DUSE_NICE=ON`.

**Does it work with libnice without libdatachannel?**
It should: the tunnel only needs an ICE agent that can use a TURN-over-TCP
server at a loopback address. We have tested it with libdatachannel only.

**Which TURN server do I use it with?**
[Metered TURN](https://www.metered.ca/stun-turn), which maintains this
repository and serves TURN over TLS on port 443. The examples and defaults
here use Metered's hostnames.

## Tests

The tunnel tests need OpenSSL 3 and a POSIX system:

```bash
cmake -S . -B build -DBUILD_DEMO=OFF -DBUILD_TUNNEL_TESTS=ON
cmake --build build && ./build/tunnel-test
```

They cover data in both directions, close propagation from each side,
`stop()`, a refused upstream connection, an untrusted certificate and a
certificate hostname mismatch.

## Licence

MIT, see [LICENSE](LICENSE). The libraries this code links against have their
own licences, which apply when you ship them: libcurl (curl licence),
libdatachannel (MPL-2.0) and libnice (LGPL-2.1 or MPL-1.1).

## Tested configuration

Run end to end against the global and Japan hostnames, relay-only, over TLS on
port 443, directly and through an HTTP proxy with Basic authentication:

- **Windows 11 x64**, Visual Studio 2022 Build Tools (MSVC 19.44),
  libdatachannel 0.24.6 built with `USE_NICE=ON`, libnice 0.1.23 and
  libcurl 8.23.0 (Schannel, SSPI) from vcpkg.
- **macOS**, Apple clang, libdatachannel 0.24.6 with `USE_NICE=ON`,
  libnice 0.1.23, libcurl 8.7.1.

Tunnel only (the tunnel tests and `turn-tls-probe` against the live TLS port;
the libdatachannel demo was not run):

- **Linux**, Ubuntu 24.04, GCC 13, libcurl 8.5.0.

Certificate validation was checked to fail closed (wrong hostname and
untrusted certificate on all three; expired certificate on Windows), as was a wrong
proxy password on Windows and macOS.

Not tested: Negotiate/Kerberos and NTLM proxy authentication, including
single sign-on as the logged-on user, because they need a proxy and domain
that require them. Please report what you see in your environment.
