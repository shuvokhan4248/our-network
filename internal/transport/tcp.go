package transport

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/shuvokhan4248/our-network/internal/protocol"
)

const (
	DefaultAddress = "127.0.0.1:9000"
	DialTimeout    = 5 * time.Second
)

var ErrConnectionClosed = errors.New("connection closed before a complete frame was received")

// ListenAndServeOnce listens on address, handles one framed request, and exits.
func ListenAndServeOnce(address string, response []byte) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	defer listener.Close()

	return ServeOnce(listener, response)
}

// ServeOnce handles one framed request on listener and sends response.
func ServeOnce(listener net.Listener, response []byte) error {
	connection, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept connection: %w", err)
	}
	defer connection.Close()

	if _, err := readFrame(connection); err != nil {
		return fmt.Errorf("read request: %w", err)
	}

	frame, err := protocol.EncodeFrame(response)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	if err := writeAll(connection, frame); err != nil {
		return fmt.Errorf("write response: %w", err)
	}

	return nil
}

// Exchange connects to address, sends one framed message, and reads one response.
func Exchange(address string, payload []byte) ([]byte, error) {
	frame, err := protocol.EncodeFrame(payload)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	connection, err := net.DialTimeout("tcp", address, DialTimeout)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", address, err)
	}
	defer connection.Close()

	if err := writeAll(connection, frame); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}

	response, err := readFrame(connection)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	return response, nil
}

func readFrame(connection net.Conn) ([]byte, error) {
	buffer := make([]byte, 0, 4096)
	chunk := make([]byte, 4096)

	for {
		read, err := connection.Read(chunk)
		if read > 0 {
			buffer = append(buffer, chunk[:read]...)
			payload, _, decodeErr := protocol.DecodeFrame(buffer)
			if decodeErr == nil {
				return payload, nil
			}
			if !errors.Is(decodeErr, protocol.ErrIncompleteFrame) {
				return nil, decodeErr
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, ErrConnectionClosed
			}
			return nil, err
		}
	}
}

func writeAll(connection net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := connection.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
