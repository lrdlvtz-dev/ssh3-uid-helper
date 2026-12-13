#!/usr/bin/env python3
import array
import errno
import ipaddress
import os
import select
import socket
import struct
import sys
import time

MAGIC = 0x434D5848
VERSION = 2
LEGACY_VERSION = 1
REQUEST = struct.Struct("!IHHQIHH16s")
RESPONSE = struct.Struct("!IHHQII")
OP_CONNECT_UDP_MULTICAST = 6
OP_JOIN_UDP_MULTICAST = 7
# RFC 3306: flags=3, scope=5, plen=64, prefix=fd00::/64. Both RFC
# 3307 dynamic Group IDs are in the >= 0x80000000 range.
MULTICAST_GROUP = "ff35:40:fd00::8000:cafe"
OTHER_MULTICAST_GROUP = "ff35:40:fd00::8000:beef"


def exchange(path, uid, operation, destination, port, expected_status=0, hold=0,
             source_port=0, version=VERSION, keep_socket=False):
    requested_version = version
    request_id = 0x1122334455667788
    payload = REQUEST.pack(
        MAGIC,
        version,
        operation,
        request_id,
        uid,
        port,
        source_port,
        ipaddress.IPv6Address(destination).packed,
    )
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    if hold:
        time.sleep(hold)
        return
    connection.sendall(payload)
    response, ancillary, flags, _ = connection.recvmsg(RESPONSE.size, socket.CMSG_SPACE(4))
    assert len(response) == RESPONSE.size and not flags, (len(response), flags)
    magic, version, status, reply_id, system_errno, reserved = RESPONSE.unpack(response)
    assert magic == MAGIC and version == requested_version and reserved == 0
    assert status == expected_status, (status, system_errno)
    if status != 0:
        assert not ancillary
        return
    assert reply_id == request_id
    descriptors = array.array("i")
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.frombytes(data[: len(data) - (len(data) % descriptors.itemsize)])
    assert len(descriptors) == 1, descriptors
    fd = descriptors[0]
    identity_socket = socket.socket(fileno=fd)
    expected_source = str(ipaddress.IPv6Address("fd00::10"))
    assert identity_socket.family == socket.AF_INET6
    assert identity_socket.getsockname()[0] == expected_source, identity_socket.getsockname()
    if source_port:
        assert identity_socket.getsockname()[1] == source_port, identity_socket.getsockname()
        expected_reuse = 1 if operation == 1 else 0
        assert identity_socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == expected_reuse
    peer = identity_socket.getpeername()
    assert peer[0] == str(ipaddress.IPv6Address(destination)) and peer[1] == port, peer
    assert os.fstat(fd).st_uid == uid, os.fstat(fd)
    message = b"cmxsafe-identity-test"
    identity_socket.sendall(message)
    assert identity_socket.recv(4096) == message
    if keep_socket:
        return identity_socket
    identity_socket.close()


def malformed(path):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    connection.sendall(b"legacy-text-request")
    response = connection.recv(RESPONSE.size)
    _, _, status, _, _, _ = RESPONSE.unpack(response)
    assert status == 1, status


def expect_raw_status(path, payload, expected, passed_fds=None, expected_errno=None):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    if passed_fds:
        rights = array.array("i", passed_fds)
        connection.sendmsg(
            [payload], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights.tobytes())]
        )
    else:
        connection.sendall(payload)
    response = connection.recv(RESPONSE.size)
    assert len(response) == RESPONSE.size
    unpacked = RESPONSE.unpack(response)
    assert unpacked[2] == expected, unpacked
    if expected_errno is not None:
        assert unpacked[4] == expected_errno, unpacked


def invalid_packets(path):
    valid = bytearray(REQUEST.pack(
        MAGIC, VERSION, 1, 7, 45678, 443, 0,
        ipaddress.IPv6Address("fd00::20").packed,
    ))
    cases = []
    wrong_magic = bytearray(valid)
    wrong_magic[0] ^= 1
    cases.append((wrong_magic, 1))
    wrong_version = bytearray(valid)
    wrong_version[5] = 3
    cases.append((wrong_version, 1))
    wrong_operation = bytearray(valid)
    wrong_operation[7] = 99
    cases.append((wrong_operation, 1))
    privileged_source = bytearray(valid)
    privileged_source[23] = 1
    cases.append((privileged_source, 4))
    zero_port = bytearray(valid)
    zero_port[20:22] = b"\x00\x00"
    cases.append((zero_port, 4))
    loopback = bytearray(valid)
    loopback[24:40] = ipaddress.IPv6Address("::1").packed
    cases.append((loopback, 4))
    cases.append((valid + b"x", 1))
    listener_with_address = bytearray(valid)
    listener_with_address[6:8] = struct.pack("!H", 3)
    cases.append((listener_with_address, 4))
    accept_without_fd = bytearray(valid)
    accept_without_fd[6:8] = struct.pack("!H", 5)
    accept_without_fd[24:40] = b"\x00" * 16
    cases.append((accept_without_fd, 1))
    multicast_connect = bytearray(valid)
    multicast_connect[6:8] = struct.pack("!H", OP_CONNECT_UDP_MULTICAST)
    multicast_connect[22:24] = struct.pack("!H", 24006)
    multicast_connect[24:40] = ipaddress.IPv6Address(MULTICAST_GROUP).packed
    legacy_multicast_connect = bytearray(multicast_connect)
    legacy_multicast_connect[4:6] = struct.pack("!H", LEGACY_VERSION)
    cases.append((legacy_multicast_connect, 1))
    multicast_without_source = bytearray(multicast_connect)
    multicast_without_source[22:24] = b"\x00\x00"
    cases.append((multicast_without_source, 4))
    multicast_connect_unicast = bytearray(multicast_connect)
    multicast_connect_unicast[24:40] = ipaddress.IPv6Address("fd00::20").packed
    cases.append((multicast_connect_unicast, 4))
    multicast_connect_loopback = bytearray(multicast_connect)
    multicast_connect_loopback[24:40] = ipaddress.IPv6Address("::1").packed
    cases.append((multicast_connect_loopback, 4))
    multicast_connect_link_local = bytearray(multicast_connect)
    multicast_connect_link_local[24:40] = ipaddress.IPv6Address("ff02::cafe").packed
    cases.append((multicast_connect_link_local, 4))
    multicast_join = bytearray(valid)
    multicast_join[6:8] = struct.pack("!H", OP_JOIN_UDP_MULTICAST)
    multicast_join[20:22] = struct.pack("!H", 16354)
    multicast_join[24:40] = ipaddress.IPv6Address(MULTICAST_GROUP).packed
    multicast_join_with_source = bytearray(multicast_join)
    multicast_join_with_source[22:24] = struct.pack("!H", 24006)
    cases.append((multicast_join_with_source, 4))
    multicast_join_unicast = bytearray(multicast_join)
    multicast_join_unicast[24:40] = ipaddress.IPv6Address("fd00::20").packed
    cases.append((multicast_join_unicast, 4))
    multicast_join_unspecified = bytearray(multicast_join)
    multicast_join_unspecified[24:40] = ipaddress.IPv6Address("::").packed
    cases.append((multicast_join_unspecified, 4))
    multicast_join_privileged = bytearray(multicast_join)
    multicast_join_privileged[20:22] = struct.pack("!H", 443)
    cases.append((multicast_join_privileged, 4))
    legacy_multicast_join = bytearray(multicast_join)
    legacy_multicast_join[4:6] = struct.pack("!H", LEGACY_VERSION)
    cases.append((legacy_multicast_join, 1))
    legacy_udp_multicast = bytearray(valid)
    legacy_udp_multicast[6:8] = struct.pack("!H", 2)
    legacy_udp_multicast[24:40] = ipaddress.IPv6Address(MULTICAST_GROUP).packed
    cases.append((legacy_udp_multicast, 4))
    for scope in (0, 1, 2, 6, 7, 9, 10, 11, 12, 13, 15):
        invalid_scope = bytearray(multicast_connect)
        invalid_scope[24:40] = ipaddress.IPv6Address(
            f"ff3{scope:x}:40:fd00::8000:cafe"
        ).packed
        cases.append((invalid_scope, 4))
    for payload, expected in cases:
        expect_raw_status(path, payload, expected)


def protocol_versions_and_source_ports(path, uid):
    # A genuine v1 packet retains the historical ephemeral-port behaviour.
    exchange(path, uid, 1, "fd00::20", 18443, version=LEGACY_VERSION)

    # v1's reserved word may not silently acquire v2 source-port semantics.
    v1_with_source = REQUEST.pack(
        MAGIC, LEGACY_VERSION, 1, 41, uid, 18443, 24001,
        ipaddress.IPv6Address("fd00::20").packed,
    )
    expect_raw_status(path, v1_with_source, 1)

    for port in (1, 443, 1023):
        privileged = REQUEST.pack(
            MAGIC, VERSION, 1, 42 + port, uid, 18443, port,
            ipaddress.IPv6Address("fd00::20").packed,
        )
        expect_raw_status(path, privileged, 4)

    tcp = exchange(path, uid, 1, "fd00::20", 18443,
                   source_port=24001, keep_socket=True)
    try:
        conflict = REQUEST.pack(
            MAGIC, VERSION, 1, 99, uid, 18443, 24001,
            ipaddress.IPv6Address("fd00::20").packed,
        )
        expect_raw_status(path, conflict, 5)
    finally:
        tcp.close()

    udp = exchange(path, uid, 2, "fd00::20", 15353,
                   source_port=24002, keep_socket=True)
    try:
        conflict = REQUEST.pack(
            MAGIC, VERSION, 2, 100, uid, 15353, 24002,
            ipaddress.IPv6Address("fd00::20").packed,
        )
        expect_raw_status(path, conflict, 5)
    finally:
        udp.close()


def request_multicast_socket(path, uid, operation, group, port, source_port=0):
    request_id = 0xA100000000000000 | operation
    payload = REQUEST.pack(
        MAGIC,
        VERSION,
        operation,
        request_id,
        uid,
        port,
        source_port,
        ipaddress.IPv6Address(group).packed,
    )
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    connection.sendall(payload)
    response, ancillary, flags, _ = connection.recvmsg(
        RESPONSE.size, socket.CMSG_SPACE(4)
    )
    assert len(response) == RESPONSE.size and not flags
    actual = RESPONSE.unpack(response)
    assert actual == (MAGIC, VERSION, 0, request_id, 0, 0), actual
    descriptors = array.array("i")
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.frombytes(data[: len(data) - (len(data) % descriptors.itemsize)])
    assert len(descriptors) == 1, descriptors
    result = socket.socket(fileno=descriptors[0])
    result.settimeout(2)
    assert result.family == socket.AF_INET6
    assert os.fstat(result.fileno()).st_uid == uid
    assert result.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
    if operation == OP_CONNECT_UDP_MULTICAST:
        expected_ifindex = socket.if_nametoindex("cmxmcast0")
        assert result.getsockopt(
            socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF
        ) == expected_ifindex
        assert result.getsockopt(
            socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP
        ) == 1
        assert result.getsockname()[:2] == ("fd00::10", source_port), result.getsockname()
        assert result.getpeername()[:2] == (group, port), result.getpeername()
    else:
        assert result.getsockname()[:2] == (group, port), result.getsockname()
        assert result.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 1
        assert result.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT) == 1
    return result


def multicast_disabled_without_interface(path, uid):
    # The option gates only multicast: the existing unicast UDP operation must
    # still return an identity-owned descriptor when it is omitted.
    request_id = 0xA200000000000002
    payload = REQUEST.pack(
        MAGIC,
        VERSION,
        2,
        request_id,
        uid,
        15353,
        0,
        ipaddress.IPv6Address("fd00::20").packed,
    )
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    connection.sendall(payload)
    response, ancillary, flags, _ = connection.recvmsg(
        RESPONSE.size, socket.CMSG_SPACE(4)
    )
    assert not flags
    assert RESPONSE.unpack(response) == (MAGIC, VERSION, 0, request_id, 0, 0)
    descriptors = array.array("i")
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.frombytes(data[: len(data) - (len(data) % descriptors.itemsize)])
    assert len(descriptors) == 1, descriptors
    identity_socket = socket.socket(fileno=descriptors[0])
    assert os.fstat(identity_socket.fileno()).st_uid == uid
    identity_socket.close()
    connection.close()

    for operation in (OP_CONNECT_UDP_MULTICAST, OP_JOIN_UDP_MULTICAST):
        request_id = 0xA200000000000000 | operation
        payload = REQUEST.pack(
            MAGIC,
            VERSION,
            operation,
            request_id,
            uid,
            16354,
            24006 if operation == OP_CONNECT_UDP_MULTICAST else 0,
            ipaddress.IPv6Address(MULTICAST_GROUP).packed,
        )
        expect_raw_status(path, payload, 5, expected_errno=errno.ENODEV)


def multicast_kernel_fanout(path, publisher_uid, subscriber_uid):
    group = MULTICAST_GROUP
    other_group = OTHER_MULTICAST_GROUP
    port = 16354
    first = request_multicast_socket(
        path, publisher_uid, OP_JOIN_UDP_MULTICAST, group, port
    )
    second = request_multicast_socket(
        path, subscriber_uid, OP_JOIN_UDP_MULTICAST, group, port
    )
    unrelated = request_multicast_socket(
        path, publisher_uid, OP_JOIN_UDP_MULTICAST, other_group, port
    )
    sender = request_multicast_socket(
        path, publisher_uid, OP_CONNECT_UDP_MULTICAST, group, port, source_port=24006
    )
    try:
        message = b"kernel-multicast-fanout"
        assert sender.send(message) == len(message)
        for receiver in (first, second):
            payload, peer = receiver.recvfrom(4096)
            assert payload == message, payload
            assert peer[:2] == ("fd00::10", 24006), peer
        unrelated.settimeout(0.25)
        try:
            unexpected = unrelated.recvfrom(4096)
        except TimeoutError:
            pass
        else:
            raise AssertionError(f"different multicast group received datagram: {unexpected!r}")

        # A wildcard bind would let unrelated unicast sent to the same UDP
        # service port enter one of the reusable listeners. Binding each
        # listener to its exact group must keep every such socket unreadable.
        unicast_sender = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            unicast_sender.bind(("fd00::11", 0))
            unicast_sender.sendto(b"unicast-must-not-enter-group", ("fd00::10", port))
            readable, _, _ = select.select([first, second, unrelated], [], [], 0.3)
            if readable:
                leaked = [(item.getsockname(), item.recvfrom(4096)) for item in readable]
                raise AssertionError(f"unicast entered multicast listener: {leaked!r}")
        finally:
            unicast_sender.close()
    finally:
        sender.close()
        unrelated.close()
        second.close()
        first.close()


def fixed_tcp_tuple_reuse(path, uid):
    source_port = 24003
    for iteration in range(250):
        try:
            exchange(path, uid, 1, "fd00::20", 18443, source_port=source_port)
        except Exception as exc:
            raise AssertionError(f"fixed TCP tuple failed at iteration {iteration}") from exc

    held = exchange(
        path, uid, 1, "fd00::20", 18443,
        source_port=24004, keep_socket=True,
    )
    try:
        request_id = 0x4455667788990011
        conflict = REQUEST.pack(
            MAGIC, VERSION, 1, request_id, uid, 18443, 24004,
            ipaddress.IPv6Address("fd00::20").packed,
        )
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        connection.settimeout(5)
        connection.connect(path)
        started = time.monotonic()
        connection.sendall(conflict)
        response, ancillary, flags, _ = connection.recvmsg(
            RESPONSE.size, socket.CMSG_SPACE(4)
        )
        elapsed = time.monotonic() - started
        actual = RESPONSE.unpack(response)
        assert len(response) == RESPONSE.size and not flags and not ancillary
        assert actual[:4] == (MAGIC, VERSION, 5, request_id), actual
        assert actual[4:] == (errno.ETIMEDOUT, 0), actual
        assert 1.5 <= elapsed <= 3.5, elapsed

        # The rejected duplicate must not disturb the established connection.
        held.sendall(b"still-established")
        assert held.recv(4096) == b"still-established"
    finally:
        held.close()

    # An unrelated connect error must not consume the tuple-retry budget.
    request_id = 0x4455667788990012
    refused = REQUEST.pack(
        MAGIC, VERSION, 1, request_id, uid, 18444, 24005,
        ipaddress.IPv6Address("fd00::20").packed,
    )
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    started = time.monotonic()
    connection.sendall(refused)
    response = connection.recv(RESPONSE.size)
    elapsed = time.monotonic() - started
    actual = RESPONSE.unpack(response)
    assert actual[:4] == (MAGIC, VERSION, 5, request_id), actual
    assert actual[4:] == (errno.ECONNREFUSED, 0), actual
    assert elapsed < 0.75, elapsed


def hold_tcp_across_membership_change(path, uid, ready_path, continue_path):
    identity_socket = exchange(
        path, uid, 1, "fd00::20", 18443, keep_socket=True
    )
    identity_socket.settimeout(5)
    ready_fd = os.open(ready_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(ready_fd, "w", encoding="ascii") as ready:
        ready.write("ready\n")
    deadline = time.monotonic() + 10
    while not os.path.exists(continue_path):
        if time.monotonic() >= deadline:
            raise TimeoutError("membership-change continuation marker was not published")
        time.sleep(0.05)
    try:
        message = b"existing-socket-retains-groups"
        identity_socket.sendall(message)
        assert identity_socket.recv(len(message)) == message
    finally:
        identity_socket.close()


def service_conflicts(path, service_uid):
    for operation, port in ((3, 18443), (4, 15353)):
        payload = REQUEST.pack(
            MAGIC, VERSION, operation, operation, service_uid, port, 0, b"\x00" * 16
        )
        expect_raw_status(path, payload, 5)


def invalid_listener_fds(path, service_uid):
    request = REQUEST.pack(
        MAGIC, VERSION, 5, 9, service_uid, 19444, 0, b"\x00" * 16
    )
    fake_listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    fake_listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    fake_listener.bind(("fd00::20", 19444))
    fake_listener.listen(1)
    expect_raw_status(path, request, 8, [fake_listener.fileno()])

    def owned_tcp(address, port, *, listening=True, ipv6_only=1):
        listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, ipv6_only)
        listener.bind((address, port))
        if listening:
            listener.listen(1)
        os.fchown(listener.fileno(), service_uid, service_uid)
        return listener

    wrong_address = owned_tcp("fd00::10", 19444)
    expect_raw_status(path, request, 8, [wrong_address.fileno()])

    wrong_port = owned_tcp("fd00::20", 19446)
    expect_raw_status(path, request, 8, [wrong_port.fileno()])

    not_listening = owned_tcp("fd00::20", 19447, listening=False)
    not_listening_request = REQUEST.pack(
        MAGIC, VERSION, 5, 11, service_uid, 19447, 0, b"\x00" * 16
    )
    expect_raw_status(path, not_listening_request, 8, [not_listening.fileno()])

    udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    udp.bind(("fd00::20", 19445))
    udp_request = REQUEST.pack(
        MAGIC, VERSION, 5, 10, service_uid, 19445, 0, b"\x00" * 16
    )
    expect_raw_status(path, udp_request, 8, [udp.fileno()])
    expect_raw_status(path, request, 1, [fake_listener.fileno(), udp.fileno()])
    fake_listener.close()
    wrong_address.close()
    wrong_port.close()
    not_listening.close()
    udp.close()


def unauthorized(path):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    response = connection.recv(RESPONSE.size)
    assert len(response) == RESPONSE.size
    assert RESPONSE.unpack(response)[2] == 2, RESPONSE.unpack(response)


def udp_blocked(path, uid):
    request_id = 0x8877665544332211
    payload = REQUEST.pack(
        MAGIC, VERSION, 2, request_id, uid, 15353, 0,
        ipaddress.IPv6Address("fd00::20").packed,
    )
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(5)
    connection.connect(path)
    connection.sendall(payload)
    response, ancillary, _, _ = connection.recvmsg(RESPONSE.size, socket.CMSG_SPACE(4))
    assert RESPONSE.unpack(response)[2] == 0
    descriptors = array.array("i")
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            descriptors.frombytes(data[: len(data) - (len(data) % descriptors.itemsize)])
    assert len(descriptors) == 1
    identity_socket = socket.socket(fileno=descriptors[0])
    identity_socket.settimeout(1)
    try:
        identity_socket.send(b"must-be-blocked")
    except PermissionError:
        return
    try:
        identity_socket.recv(4096)
    except TimeoutError:
        return
    raise AssertionError("UDP crossed the deny-by-default guard without a grant")


if __name__ == "__main__":
    command = sys.argv[1]
    path = sys.argv[2]
    if command == "tcp":
        exchange(path, int(sys.argv[3]), 1, "fd00::20", 18443)
    elif command == "udp":
        exchange(path, int(sys.argv[3]), 2, "fd00::20", 15353)
    elif command == "invalid-identity":
        exchange(path, 0, 1, "fd00::20", 18443, expected_status=3)
    elif command == "identity-rejected":
        exchange(path, int(sys.argv[3]), 1, "fd00::20", 18443, expected_status=3)
    elif command == "tcp-blocked":
        exchange(path, int(sys.argv[3]), 1, "fd00::20", 18443, expected_status=5)
    elif command == "udp-blocked":
        udp_blocked(path, int(sys.argv[3]))
    elif command == "slow":
        exchange(path, 0, 1, "fd00::20", 18443, hold=float(sys.argv[3]))
    elif command == "malformed":
        malformed(path)
    elif command == "invalid-packets":
        invalid_packets(path)
    elif command == "service-conflicts":
        service_conflicts(path, int(sys.argv[3]))
    elif command == "invalid-listener-fds":
        invalid_listener_fds(path, int(sys.argv[3]))
    elif command == "protocol-v2":
        protocol_versions_and_source_ports(path, int(sys.argv[3]))
    elif command == "tcp-fixed-reuse":
        fixed_tcp_tuple_reuse(path, int(sys.argv[3]))
    elif command == "multicast-fanout":
        multicast_kernel_fanout(path, int(sys.argv[3]), int(sys.argv[4]))
    elif command == "multicast-disabled":
        multicast_disabled_without_interface(path, int(sys.argv[3]))
    elif command == "hold-tcp":
        hold_tcp_across_membership_change(
            path, int(sys.argv[3]), sys.argv[4], sys.argv[5]
        )
    elif command == "unauthorized":
        unauthorized(path)
    else:
        raise SystemExit(f"unknown command: {command}")
