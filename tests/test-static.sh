#!/bin/sh
set -eu

repo=$(dirname -- "$0")
repo=$(cd -- "$repo/.." && pwd)

[ ! -e "$repo/src/helper_daemon.cpp" ]
[ ! -e "$repo/src/helper_client.cpp" ]
[ ! -e "$repo/src/run_all_tests.sh" ]
[ ! -e "$repo/test_report.txt" ]
[ ! -e "$repo/src/echo_client.cpp" ]
[ ! -e "$repo/src/echo_server.cpp" ]
[ ! -e "$repo/src/fd_sender_uid.cpp" ]
[ ! -e "$repo/src/uid_socket.cpp" ]

grep -Fq 'SOCK_SEQPACKET' "$repo/src/helper_daemon_v2.cpp"
grep -Fq '/run/ssh3-helper/helper.sock' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'getpwuid_r' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'getgrouplist' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'kMaxNssGroups = 256' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'setgroups(identity.groups.size(), identity.groups.data())' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'current_groups_match(identity.groups)' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'PR_GET_NO_NEW_PRIVS' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'nss-supplementary-gid-socket-credentials-v1' "$repo/scripts/build_cmxsafe_release.sh"
grep -Fq 'bind(socket_fd.value' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'AF_INET6' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'IPV6_V6ONLY' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'MSG_NOSIGNAL' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'kListenTcp = 3' "$repo/src/protocol.h"
grep -Fq 'kBindUdp = 4' "$repo/src/protocol.h"
grep -Fq 'kAcceptTcp = 5' "$repo/src/protocol.h"
grep -Fq 'kConnectUdpMulticast = 6' "$repo/src/protocol.h"
grep -Fq 'kJoinUdpMulticast = 7' "$repo/src/protocol.h"
grep -Fq 'listenIdentityTCP' "$repo/src/dial_uid.go"
grep -Fq 'bindIdentityUDP' "$repo/src/dial_uid.go"
grep -Fq 'bindIdentityUDPMulticast' "$repo/src/dial_uid.go"
grep -Fq 'IPV6_JOIN_GROUP' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'IPV6_MULTICAST_ALL' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'IPV6_MULTICAST_IF' "$repo/src/helper_daemon_v2.cpp"
grep -Fq -- '--multicast-interface' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'ipv6-multicast-pinned-interface-v1' "$repo/scripts/build_cmxsafe_release.sh"
grep -Fq 'if (adding) flags |= IFA_F_NODAD;' "$repo/endpoint/cmxsafe-endpointd.c"
grep -Fq 'SO_REUSEPORT' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'accept_identity_socket' "$repo/src/helper_daemon_v2.cpp"
grep -Fq 'c5d8de70b5327145858b984db54948a82fdbeb0a' "$repo/tests/test-ssh3-integration.sh"
[ -x "$repo/tests/check_ssh3_forwarding.py" ]
[ -x "$repo/tests/test-ssh3-forwarding-e2e.sh" ]
grep -Fq 'test-ssh3-forwarding-e2e.sh' "$repo/tests/Dockerfile"
[ ! -e "$repo/tests/echo_servers.py" ]

if grep -Fq '/tmp/ssh3-helper.sock' "$repo/src/helper_daemon_v2.cpp" "$repo/src/dial_uid.go"; then
    echo 'insecure /tmp endpoint remains in production code' >&2
    exit 1
fi
if grep -Eq 'gid=|host=|sscanf' "$repo/src/helper_daemon_v2.cpp" "$repo/src/dial_uid.go"; then
    echo 'legacy textual request protocol remains in production code' >&2
    exit 1
fi
if grep -Eq 'AF_INET[^6]' "$repo/src/helper_daemon_v2.cpp"; then
    echo 'IPv4 socket family remains in the daemon' >&2
    exit 1
fi

if grep -Fq 'join_multicast_interfaces' "$repo/src/helper_daemon_v2.cpp" ||
   grep -Fq 'getifaddrs' "$repo/src/helper_daemon_v2.cpp"; then
    echo 'multicast helper still discovers or joins arbitrary interfaces' >&2
    exit 1
fi

if grep -Fq 'setgroups(0, nullptr)' "$repo/src/helper_daemon_v2.cpp" ||
   grep -Fq 'supplementary-group-clearing' "$repo/scripts/build_cmxsafe_release.sh"; then
    echo 'legacy supplementary-group clearing remains in the helper release contract' >&2
    exit 1
fi

if grep -Eq 'net\.(Dial|DialTCP|DialUDP|Listen|ListenTCP|ListenUDP)\(' "$repo/src/dial_uid.go"; then
    echo 'production Go client opens a protected IP socket directly' >&2
    exit 1
fi

grep -Fq 'dialIdentityTCP' "$repo/ssh3-uid-helper.patch"
grep -Fq 'dialIdentityUDP' "$repo/ssh3-uid-helper.patch"
grep -Fq 'bindIdentityUDPMulticast' "$repo/ssh3-uid-helper.patch"

echo 'static security checks passed'
