package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/shuvokhan4248/our-network/internal/protocol"
)

func TestExchange(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- ServeOnce(listener, []byte("hello from server"))
	}()

	response, err := Exchange(listener.Addr().String(), []byte("hello from client"))
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "hello from server" {
		t.Fatalf("got %q, want %q", response, "hello from server")
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestReadFrameClosedBeforeComplete(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	result := make(chan error, 1)
	go func() {
		_, err := readFrame(server)
		result <- err
	}()

	if _, err := client.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, ErrConnectionClosed) {
		t.Fatalf("got %v, want ErrConnectionClosed", err)
	}
}

func TestReadFrameRejectsOversizedHeader(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	result := make(chan error, 1)
	go func() {
		_, err := readFrame(server)
		result <- err
	}()

	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, protocol.MaxFrameSize+1)
	if _, err := client.Write(header); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}

func TestExchangeRejectsOversizedPayload(t *testing.T) {
	payload := make([]byte, protocol.MaxFrameSize+1)
	_, err := Exchange("127.0.0.1:0", payload)
	if !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}
