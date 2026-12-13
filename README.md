# CMXsafe SSH3 identity and mirror-socket components

This repository contains the Linux privilege-separation helper used by SSH3 to
create IPv6 TCP and UDP sockets with the identity of the authenticated CMXsafe
account. This includes outbound ephemeral or explicitly bound source sockets
and inbound service sockets.

This CMXsafe fork is **Linux-only**. It depends on Linux network namespaces,
Netlink, `SO_PEERCRED`, `SCM_RIGHTS`, and UID/GID semantics; macOS and BSD SSH3
test matrices do not apply to this integration.

The helper and its SSH3 adapter live in `src/`. The separately deployable
endpoint daemon belongs under `endpoint/`; it is intentionally a distinct
process and security boundary. Signed release archives package both executables
so consumers can pin one verified artifact, but they must still be installed
and run in their respective gateway and endpoint roles. A complete CMXsafe
Mirror Socket requires that endpoint daemon as well as this gateway-side
helper. The helper alone does **not** claim to implement an end-to-end Mirror
Socket.

The original helper was developed by Younes Douici during his CY Tech
internship under David Hoz Diego's supervision. Subsequent CMXsafe integration
and hardening retain that attribution in this README and the repository
history.

The helper is an L4 socket factory. It is **not** a policy engine and does not
read, create, enable or disable CMXsafe Security Contexts. The external
CMXsafe enforcer remains deny-by-default and decides whether packets emitted by
the returned socket may travel.

## Security contract

The authenticated UID is the only identity sent by SSH3:

```text
authenticated UID
  -> local passwd entry
  -> bounded NSS primary and supplementary GID vector
  -> canonical 32-hex username
  -> canonical source IPv6
  -> bind(canonical IPv6, ephemeral, requested source, or unicast service port)
     or bind(authorized multicast group and service port)
  -> connect(destination), listen/receive, or join an IPv6 multicast group
  -> SCM_RIGHTS back to SSH3
```

The request cannot supply a GID, supplementary group or source address. The
daemon obtains the primary GID and username with `getpwuid_r()`, accepts only a
lowercase 32-hex username, and independently expands the account's current NSS
group vector with `getgrouplist()` for every helper request. The bounded vector
must contain the primary GID, contain no duplicate GIDs and have at most 256
entries. A changed UID/name/primary-GID mapping, an inconsistent result or an
oversized group vector fails closed before socket creation. For example:

```text
username: 7101f6db2b3978940000aa5500000001
IPv6:     7101:f6db:2b39:7894:0000:aa55:0000:0001
```

Before creating the network socket, the worker installs exactly that bounded
group vector, drops its real/effective/saved GID and UID, disables retained
capabilities and sets `no_new_privs`. It verifies the resulting UID, primary
GID, complete group vector, keep-caps state and `no_new_privs` state. Only then
does it create an `AF_INET6` socket. Unicast and multicast publisher sockets
bind the canonical source address; multicast subscriber sockets bind the exact
group on the requested service port so the kernel can deliver group traffic
without admitting unicast sent to that port.

NSS membership is deliberately evaluated in the short-lived worker for each
new connect, bind, listen, join or accept operation; it is not cached by the root
accept loop and is not supplied by the SSH3 peer. Once an updated group
database is visible and acknowledged, requests whose NSS snapshot starts
after that boundary no longer receive a removed GID. A concurrent request that
already captured its NSS snapshot retains that snapshot, even if its socket is
created later. Sockets already created likewise retain the kernel credential
snapshot attached to their open file description until they close. The
component manifest advertises this behavior as
`nss-supplementary-gid-socket-credentials-v1`; releases with the former
`supplementary-group-clearing` behavior do not satisfy that capability.

The gateway is a proxy, not a router. The helper creates sockets that originate
inside the gateway namespace. It never forwards L3 packets and does not require
`NET_ADMIN`. CMXsafe's nftables `forward` hook remains an unconditional
anti-routing barrier.

## IPC protocol

SSH3 connects to `/run/ssh3-helper/helper.sock` using Unix `SOCK_SEQPACKET`.
The fixed-size, network-byte-order protocol has two explicit wire versions.
Version 1 remains accepted for compatibility and always requests a
kernel-assigned ephemeral source port for outbound connections. Version 2
contains:

- magic and protocol version;
- operation (`TCP_CONNECT`, `UDP_CONNECT`, `TCP_LISTEN`, `UDP_BIND`,
  `TCP_ACCEPT`, `CONNECT_UDP_MULTICAST` or `JOIN_UDP_MULTICAST`);
- random request identifier;
- authenticated UID;
- destination IPv6 and port for connections, only the service port for a
  unicast listener/bind request, or the group IPv6 and service port for a
  multicast join;
- a source port for `TCP_CONNECT`, `UDP_CONNECT` and
  `CONNECT_UDP_MULTICAST` (zero asks the kernel for an ephemeral port on the
  two legacy unicast operations, as in v1).

A non-zero v2 source port is restricted to `1024..65535`.
`CONNECT_UDP_MULTICAST` requires that non-zero port so the publisher preserves
the source port observed by SSH3; it never substitutes an ephemeral port.
Ports `1..1023`, a non-zero source-port word in v1, and a source port on a
service operation are rejected before socket creation. The worker binds the
canonical IPv6 and requested port only after dropping UID, GID and
capabilities. If the tuple is
being reused after a completed TCP connection, `TCP_CONNECT` enables
`SO_REUSEADDR` and retries only `EADDRINUSE`/`EADDRNOTAVAIL` within the global
connect timeout. An identical tuple that is still established times out and
fails closed; the daemon never falls back to another port or wildcard address.
Unicast UDP connects and service sockets retain their previous reuse
behaviour.

A service request cannot supply a bind address: those 16 request bytes must be
zero and the daemon always binds the IPv6 derived from the UID. TCP listeners
use a fixed daemon-controlled backlog and UDP service sockets are deliberately
created without `SO_REUSEPORT` or `SO_REUSEADDR`, preventing a second process
from joining the protected service port. Service ports are restricted to
`1024..65535`: the worker creates the socket only after dropping identity and
all capabilities, so privileged ports fail closed instead of weakening that
ordering.

TCP acceptance also crosses the privilege boundary. Calling `accept()` in the
root proxy would create the accepted socket under root even when the listener
belongs to the service UID. `TCP_ACCEPT` therefore carries exactly one
listener descriptor into a short-lived helper worker. The daemon verifies its
owner, family, canonical address, port, type and listening state, drops to the
service identity, and only then calls `accept4()` and returns the connected
descriptor. The Go `identityTCPListener` performs this transparently for every
accepted connection. Extra, missing, UDP, root-owned or endpoint-mismatched
descriptors are rejected.

IPv6 multicast uses two new, explicit v2 operations without changing the
40-byte wire size or the meaning of any v1/v2 unicast operation. Both require
an unscoped IPv6 multicast address in one of the assigned scopes: realm-local
(`3`), admin-local (`4`), site-local (`5`), organization-local (`8`) or global
(`e`). Interface-local, link-local, unassigned and reserved scopes are rejected.
Ordinary `UDP_CONNECT` still rejects every multicast destination and ordinary
`UDP_BIND` still requires a zero destination field.

The regression address `ff35:40:fd00::8000:cafe` is deliberately an RFC 3306
prefix-based group: scope `5`, prefix length `64`, prefix `fd00::/64`, and the
RFC 3307 dynamic Group ID `0x8000cafe` (at least `0x80000000`).

Multicast operations are disabled unless the daemon starts with exactly one
`--multicast-interface IFACE`. Startup validates that the interface exists, is
UP, multicast-capable and is not loopback. `CONNECT_UDP_MULTICAST` sets
`IPV6_MULTICAST_IF` to that fixed interface and explicitly enables
`IPV6_MULTICAST_LOOP`; it never relies on the namespace's default multicast
route. `JOIN_UDP_MULTICAST` is restricted to ports
`1024..65535`. After the worker has dropped to the authenticated UID/GID vector,
it creates an IPv6-only UDP socket, enables `SO_REUSEADDR` and `SO_REUSEPORT`,
disables `IPV6_MULTICAST_ALL`, binds the exact `group:port`, and applies
one `IPV6_JOIN_GROUP` on that same fixed interface. It never joins `eth0`,
`net1`, or any other interface implicitly. Each authenticated SSH3 session
receives its own socket. Multiple authorized sessions may therefore join the
same group and port, and the Linux kernel delivers a copy to each; the helper
and SSH3 do not implement a user-space fanout loop. Disabling
`IPV6_MULTICAST_ALL` prevents a socket from receiving traffic solely because a
different process joined another group on the same port. The exact group bind
also prevents unicast addressed to the same service port from entering a
multicast listener.

The release manifest advertises both `ipv6-multicast-connect-join-v1` and
`ipv6-multicast-pinned-interface-v1`. A control plane must require the second
capability before enabling multicast; the first capability alone does not prove
that traffic is isolated to an operator-selected gateway interface.

The response repeats the version and request identifier, returns a structured
status and system errno, and includes exactly one `SCM_RIGHTS` descriptor only
on success. The Go client checks the root peer with `SO_PEERCRED`, applies a
deadline, handles `EAGAIN` through Go's runtime poller, and validates the
returned socket's family, transport, source and destination.

The daemon independently authenticates the SSH3 process with `SO_PEERCRED`.
Its root accept loop never waits for a request body: each accepted client is
handled by a bounded child with receive/send and connect deadlines. This keeps
slow or abandoned clients from blocking new sessions.

## Build

Requirements: Linux, a C++17 compiler, Go 1.21+ and GNU Make.

```bash
make
make test
```

The daemon is written in C++ and links only against the standard Linux C/C++
runtime. The Go client uses `golang.org/x/sys/unix` and is copied into the
pinned SSH3 source tree when building SSH3.

The repository is licensed under Apache License 2.0. See `LICENSE`.

CMXsafe helper releases are published only from `cmxsafe-helper-v*` tags.
Each experimental prerelease contains Linux `amd64` and `arm64` bundles with
both `cmxsafe-ssh3-helper` and `cmxsafe-endpointd`, SHA-256 checksums, an SPDX
SBOM, a component/capability manifest, a keyless Sigstore bundle, and GitHub
build provenance. Both executables are hardened PIE binaries dynamically
linked against glibc; the manifest records the supported minimum glibc rather
than claiming static portability. Consumers must pin the approved archive
digest and protocol capabilities; they must not build or download a mutable
branch at runtime.

## Install

Create the dedicated group, install the daemon and unit, then start it:

```bash
sudo groupadd --system ssh3-helper
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now cmxsafe-ssh3-helper.service
```

The systemd service creates `/run/ssh3-helper` as a private runtime directory,
runs the daemon as root with only `CAP_SETUID` and `CAP_SETGID`, restricts it to
Unix and IPv6 sockets, and applies filesystem, namespace and device hardening.
The socket is `0660 root:ssh3-helper`; the current SSH3 deployment calls it as
root and is additionally checked as UID 0 by the daemon.

The packaged unit intentionally leaves multicast disabled. A deployment that
enables it must extend the daemon command with a dedicated, trusted gateway bus,
for example `--multicast-interface cmxmcast0`. Do not select an endpoint-facing
or general-purpose interface. CMXsafe's Kubernetes deployment supplies the
fixed interface explicitly rather than allowing a request to choose one.

The signed archive also contains `cmxsafe-endpointd`, `ENDPOINTD.md`, and its
NOTICE. Install that binary only on endpoint systems that participate in Mirror
Sockets and follow `ENDPOINTD.md`; it requires a separately protected Unix
socket directory and `CAP_NET_ADMIN` (or root). Co-packaging does not authorize
running endpointd in the gateway helper's security context.

## SSH3 integration

`ssh3-uid-helper.patch` is the historical, identity-only adapter for SSH3 pull
request #166. Applying it demonstrates gateway Identity Sockets, but does not
produce the strict end-to-end Mirror Socket implementation. New deployments
should use the coordinated
[`lrdlvtz-dev/ssh3-cmxsafe`](https://github.com/lrdlvtz-dev/ssh3-cmxsafe) fork,
which carries the versioned direct/reverse tuple wire format and endpointd
lease integration exercised by `make test-mirror-e2e`.

The patch is pinned and tested against:

```text
francoismichel/ssh3@c5d8de70b5327145858b984db54948a82fdbeb0a
(pull request #166: direct and reverse TCP/UDP forwarding)
```

```bash
git clone https://github.com/francoismichel/ssh3.git
cd ssh3
git fetch origin pull/166/head
git checkout FETCH_HEAD
test "$(git rev-parse HEAD)" = c5d8de70b5327145858b984db54948a82fdbeb0a
git apply ../ssh3-uid-helper/ssh3-uid-helper.patch
cp ../ssh3-uid-helper/src/dial_uid.go cmd/
go test ./cmd/ssh3-server
```

All server-side SSH3 port-forwarding sockets use the authenticated
`unix_util.User.Uid`. Direct TCP/UDP forwarding uses `CONNECT_TCP` and
`CONNECT_UDP`; reverse TCP uses `LISTEN_TCP` plus one `TCP_ACCEPT` per accepted
connection; reverse UDP uses `UDP_BIND`. A unicast reverse bind must name the
canonical IPv6 of the authenticated identity. Wildcard, IPv4, loopback and a
different user's IPv6 are rejected. An explicitly multicast reverse bind uses
`JOIN_UDP_MULTICAST` instead. Multicast direct forwarding requires the
observed source port and uses `CONNECT_UDP_MULTICAST`; legacy clients that do
not carry that port fail closed. There is no root-owned fallback: a helper
error fails the forwarding setup or data channel closed.

Only the server-side sockets inside the CMXsafe gateway use this helper. The
client-side listener for direct forwarding and client-side target connection
for reverse forwarding remain on the SSH3 client machine and are outside the
gateway identity boundary.

Only IP sockets that represent a CMXsafe identity belong to this contract.
The pre-authentication SSH3 HTTPS/QUIC endpoint, Unix IPC and SSH-agent Unix
sockets are gateway infrastructure and are not per-user protected-pool
sockets. Client-side local forwarding listeners also live on the SSH3 client,
not inside the CMXsafe gateway. Within the gateway, opening a protected-pool IP
socket directly with `net.Dial*` or `net.Listen*` is a policy bypass.

## Tests

The permanent suite contains:

- Go unit tests for encoding, IPv6-only validation, delayed `SCM_RIGHTS`
  reception, peer authentication, v1/v2 encoding, source-port range checks,
  multicast scope validation, and returned-FD ownership and local/remote
  endpoint validation;
- static security assertions that exclude the `/tmp` endpoint, textual
  UID/GID protocol and IPv4 socket family;
- a disposable privileged-container test that creates canonical client and
  service accounts and proves real TCP/UDP connects, TCP listen, UDP bind,
  canonical IPv6 endpoints and the UID observed by Netfilter;
- a kernel multicast regression that obtains two independently owned sockets
  for the same IPv6 group and port, proves that both receive one publisher's
  datagram, proves that a socket joined to a different group does not, and
  rejects unicast addressed to the same UDP service port;
- a live patched-SSH3 E2E that moves traffic through direct and reverse TCP
  and UDP port forwardings while every server-side socket uses the helper;
- malformed request, invalid identity, privileged source port, occupied source
  port, v1 reserved-field misuse, slow-client and worker-saturation negative
  tests, including forged listener descriptors;
- a clean checkout test that applies the patch and compiles the pinned SSH3
  server.

Run the kernel and live SSH3 forwarding E2E tests without changing host
accounts:

```bash
docker build -t cmxsafe-ssh3-helper-test -f tests/Dockerfile .
docker run --rm --privileged cmxsafe-ssh3-helper-test
```

The same operation is available as `make test-kernel`.

Run the pinned upstream integration test:

```bash
./tests/test-ssh3-integration.sh
```

The same operation is available as `make test-ssh3`.

Run the strict Identity/Mirror Socket integration against the coordinated
CMXsafe SSH3 fork:

```bash
make test-mirror-e2e
```

This target builds the helper, endpoint daemon and pinned SSH3 source in a
disposable Docker image, then runs them in three isolated network namespaces.
It proves at kernel level that a direct client ingress port is preserved by the
gateway Identity Socket and observed by the final service together with the
canonical identity IPv6. In the reverse direction it proves that the observed
peer tuple becomes the endpoint Mirror Socket tuple, that concurrent channel
leases keep the `/128` present until the final release, and that replies return
without crossing channel payloads. An occupied Identity Socket port and a
stopped endpoint daemon are both checked to fail closed.

The default input and release workflows are pinned to `ssh3-cmxsafe` commit
`6af6213abba46a865d94d36ec33c0e5fb2bdb9d3`. Set `SSH3_CMXSAFE_REPO` to use a
different local checkout and `SSH3_CMXSAFE_COMMIT` to select another immutable
revision. That pin validates the merged Identity/Mirror Socket baseline; it is
not advanced to an unmerged SSH3 multicast branch. The helper's local wire
contract fixes `CONNECT_UDP_MULTICAST` and `JOIN_UDP_MULTICAST` as operations 6
and 7, while coordinated SSH3/helper multicast acceptance remains a CMXsafe
gate and must pass there before the remote integration pin moves.

Docker with privileged-container support is required; all network namespaces
are created inside the disposable container and removed on exit. The
Linux-only GitHub Actions workflow in `.github/workflows/mirror-e2e.yml` checks
out that exact SSH3 revision and runs the same privileged-container test; there
is deliberately no macOS or BSD matrix for these Linux kernel features.

The historical IPv4/socket proof-of-concept programs, unauthenticated daemon
v1, textual client and host-specific test orchestrator have been removed. The
repository contains no alternative proxy socket factory that can be built or
used to bypass the helper.

## Operational failure model

- Missing helper: SSH3 rejects the forwarding channel.
- Invalid UID/account/username: the helper returns `INVALID_IDENTITY`.
- Canonical IPv6 not assigned locally: `bind()` fails; no wildcard source is
  substituted.
- Service port already owned: the helper fails closed with `EADDRINUSE`; it
  never shares the protected port.
- Requested outbound source port already owned: the helper fails closed with
  `EADDRINUSE`; it never silently selects a different source port.
- Missing `--multicast-interface`: unicast operations remain available, while
  both multicast operations fail with `ENODEV` and return no descriptor.
- Configured multicast interface missing, down, loopback or not
  multicast-capable: daemon startup fails closed.
- The fixed interface rejects the group join or outbound interface selection:
  the multicast request fails and no descriptor is returned; the daemon never
  retries on another interface.
- Missing Security Context: the socket may be created, but the external
  enforcer blocks its traffic.
- Enforcer unhealthy: gateway readiness remains failed closed; the helper does
  not attempt to repair or bypass policy.
- Dashboard unavailable: the last installed enforcer rules remain active; the
  helper has no dashboard dependency.
