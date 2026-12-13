//go:build linux

package cmd

import (
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func assertSocketUID(t *testing.T, connection syscall.Conn, expected uint32) {
	t.Helper()
	raw, err := connection.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var state unix.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) {
		statErr = unix.Fstat(int(fd), &state)
	}); err != nil {
		t.Fatal(err)
	}
	if statErr != nil || state.Uid != expected {
		t.Fatalf("socket uid=%d, want %d (error=%v)", state.Uid, expected, statErr)
	}
}

func TestRealDaemonMulticast(t *testing.T) {
	if os.Getenv("CMXSAFE_HELPER_INTEGRATION") != "1" {
		t.Skip("set CMXSAFE_HELPER_INTEGRATION=1 inside the disposable test container")
	}
	uid64, err := strconv.ParseUint(os.Getenv("CMXSAFE_HELPER_TEST_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(uid64)
	serviceUID64, err := strconv.ParseUint(os.Getenv("CMXSAFE_HELPER_TEST_SERVICE_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	serviceUID := uint32(serviceUID64)
	helperSocketPath = os.Getenv("CMXSAFE_HELPER_TEST_SOCKET")
	helperExpectedUID = 0
	group := &net.UDPAddr{IP: net.ParseIP("ff35:40:fd00::8000:d00d"), Port: 16355}
	first, err := bindIdentityUDPMulticast(uid, group)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := bindIdentityUDPMulticast(serviceUID, group)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	assertSocketUID(t, first, uid)
	assertSocketUID(t, second, serviceUID)
	sender, err := dialIdentityUDPFrom(uid, 24007, group)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	assertSocketUID(t, sender, uid)
	message := []byte("go-kernel-multicast-fanout")
	if _, err := sender.Write(message); err != nil {
		t.Fatal(err)
	}
	for index, receiver := range []*net.UDPConn{first, second} {
		if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, len(message))
		length, peer, err := receiver.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("receiver %d: %v", index, err)
		}
		if string(buffer[:length]) != string(message) || !peer.IP.Equal(net.ParseIP("fd00::10")) || peer.Port != 24007 {
			t.Fatalf("receiver %d got payload=%q peer=%s", index, buffer[:length], peer)
		}
	}
}

func TestRealDaemonTCPAndUDP(t *testing.T) {
	if os.Getenv("CMXSAFE_HELPER_INTEGRATION") != "1" {
		t.Skip("set CMXSAFE_HELPER_INTEGRATION=1 inside the disposable test container")
	}
	uid64, err := strconv.ParseUint(os.Getenv("CMXSAFE_HELPER_TEST_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	helperSocketPath = os.Getenv("CMXSAFE_HELPER_TEST_SOCKET")
	helperExpectedUID = 0
	serviceUID64, err := strconv.ParseUint(os.Getenv("CMXSAFE_HELPER_TEST_SERVICE_UID"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	serviceUID := uint32(serviceUID64)
	if _, err := listenIdentityTCP(serviceUID, &net.TCPAddr{
		IP: net.ParseIP("fd00::10"), Port: 19443,
	}); err == nil {
		t.Fatal("TCP reverse forwarding accepted a bind address from another identity")
	}
	if _, err := bindIdentityUDP(serviceUID, &net.UDPAddr{
		IP: net.IPv6unspecified, Port: 16353,
	}); err == nil {
		t.Fatal("UDP reverse forwarding accepted a wildcard bind address")
	}

	tcpListener, err := listenIdentityTCP(serviceUID, &net.TCPAddr{
		IP: net.ParseIP("fd00::20"), Port: 19443,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	assertSocketUID(t, tcpListener, serviceUID)
	tcpServiceDone := make(chan error, 1)
	go func() {
		connection, acceptErr := tcpListener.AcceptTCP()
		if acceptErr != nil {
			tcpServiceDone <- acceptErr
			return
		}
		defer connection.Close()
		buffer := make([]byte, 32)
		length, readErr := connection.Read(buffer)
		if readErr == nil {
			_, readErr = connection.Write(buffer[:length])
		}
		tcpServiceDone <- readErr
	}()

	udpService, err := bindIdentityUDP(serviceUID, &net.UDPAddr{
		IP: net.ParseIP("fd00::20"), Port: 16353,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer udpService.Close()
	assertSocketUID(t, udpService, serviceUID)
	udpServiceDone := make(chan error, 1)
	go func() {
		buffer := make([]byte, 32)
		length, peer, readErr := udpService.ReadFromUDP(buffer)
		if readErr == nil {
			_, readErr = udpService.WriteToUDP(buffer[:length], peer)
		}
		udpServiceDone <- readErr
	}()

	tcp, err := dialIdentityTCP(uint32(uid64), &net.TCPAddr{IP: net.ParseIP("fd00::20"), Port: 18443})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tcp.Write([]byte("go-tcp")); err != nil {
		t.Fatal(err)
	}
	tcpReply := make([]byte, 6)
	if _, err := tcp.Read(tcpReply); err != nil || string(tcpReply) != "go-tcp" {
		t.Fatalf("TCP echo: %q, %v", tcpReply, err)
	}
	tcp.Close()

	udp, err := dialIdentityUDP(uint32(uid64), &net.UDPAddr{IP: net.ParseIP("fd00::20"), Port: 15353})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write([]byte("go-udp")); err != nil {
		t.Fatal(err)
	}
	udpReply := make([]byte, 6)
	if _, err := udp.Read(udpReply); err != nil || string(udpReply) != "go-udp" {
		t.Fatalf("UDP echo: %q, %v", udpReply, err)
	}
	udp.Close()

	serviceTCP, err := dialIdentityTCP(uint32(uid64), &net.TCPAddr{IP: net.ParseIP("fd00::20"), Port: 19443})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serviceTCP.Write([]byte("helper-listen-tcp")); err != nil {
		t.Fatal(err)
	}
	serviceTCPReply := make([]byte, len("helper-listen-tcp"))
	if _, err := serviceTCP.Read(serviceTCPReply); err != nil || string(serviceTCPReply) != "helper-listen-tcp" {
		t.Fatalf("helper TCP listener echo: %q, %v", serviceTCPReply, err)
	}
	serviceTCP.Close()

	serviceUDP, err := dialIdentityUDP(uint32(uid64), &net.UDPAddr{IP: net.ParseIP("fd00::20"), Port: 16353})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serviceUDP.Write([]byte("helper-bind-udp")); err != nil {
		t.Fatal(err)
	}
	serviceUDP.SetReadDeadline(time.Now().Add(time.Second))
	serviceUDPReply := make([]byte, len("helper-bind-udp"))
	if _, err := serviceUDP.Read(serviceUDPReply); err != nil || string(serviceUDPReply) != "helper-bind-udp" {
		t.Fatalf("helper UDP service echo: %q, %v", serviceUDPReply, err)
	}
	serviceUDP.Close()

	fixedTCP, err := dialIdentityTCPFrom(uint32(uid64), 24001, &net.TCPAddr{
		IP: net.ParseIP("fd00::20"), Port: 19443,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fixedTCP.Close()
	assertSocketUID(t, fixedTCP, uint32(uid64))
	if local := fixedTCP.LocalAddr().(*net.TCPAddr); !local.IP.Equal(net.ParseIP("fd00::10")) || local.Port != 24001 {
		t.Fatalf("fixed TCP source=%s, want [fd00::10]:24001", local)
	}
	if _, err := dialIdentityTCPFrom(uint32(uid64), 24001, &net.TCPAddr{
		IP: net.ParseIP("fd00::20"), Port: 19443,
	}); err == nil {
		t.Fatal("conflicting fixed TCP source port was accepted")
	}

	fixedUDP, err := dialIdentityUDPFrom(uint32(uid64), 24002, &net.UDPAddr{
		IP: net.ParseIP("fd00::20"), Port: 16353,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fixedUDP.Close()
	assertSocketUID(t, fixedUDP, uint32(uid64))
	if local := fixedUDP.LocalAddr().(*net.UDPAddr); !local.IP.Equal(net.ParseIP("fd00::10")) || local.Port != 24002 {
		t.Fatalf("fixed UDP source=%s, want [fd00::10]:24002", local)
	}
	if _, err := dialIdentityUDPFrom(uint32(uid64), 24002, &net.UDPAddr{
		IP: net.ParseIP("fd00::20"), Port: 16353,
	}); err == nil {
		t.Fatal("conflicting fixed UDP source port was accepted")
	}

	if err := <-tcpServiceDone; err != nil {
		t.Fatal(err)
	}
	if err := <-udpServiceDone; err != nil {
		t.Fatal(err)
	}
}
