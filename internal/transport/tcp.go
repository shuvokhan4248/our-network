package transport

import (
	"crypto/tls"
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

var (
	ErrConnectionClosed = errors.New("connection closed before a complete frame was received")
	ErrTLSConfig        = errors.New("TLS configuration must require TLS 1.3 or newer")
)

type Session struct {
	connection net.Conn
	buffer     []byte
}

func NewSession(connection net.Conn) *Session {
	return &Session{connection: connection}
}

func (session *Session) Send(message protocol.Message) error {
	messageData, err := protocol.EncodeMessage(message)
	if err != nil {
		return err
	}
	frame, err := protocol.EncodeFrame(messageData)
	if err != nil {
		return err
	}
	return writeAll(session.connection, frame)
}

func (session *Session) Receive() (protocol.Message, error) {
	frame, err := readFrameBuffered(session.connection, &session.buffer)
	if err != nil {
		return protocol.Message{}, err
	}
	return protocol.DecodeMessage(frame)
}

func (session *Session) Heartbeat() error {
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeHeartbeat, nil)); err != nil {
		return err
	}
	message, err := session.Receive()
	if err != nil {
		return err
	}
	if message.Type != protocol.MessageTypeHeartbeatAck || len(message.Payload) != 0 {
		return fmt.Errorf("unexpected heartbeat response: type %d", message.Type)
	}
	return nil
}

func (session *Session) Close() error {
	shutdownErr := session.Send(protocol.NewMessage(protocol.MessageTypeShutdown, nil))
	closeErr := session.connection.Close()
	if shutdownErr != nil {
		return shutdownErr
	}
	return closeErr
}

func ListenAndServeOnce(address string, config *tls.Config, response []byte) error {
	config, err := secureConfig(config)
	if err != nil {
		return err
	}

	listener, err := tls.Listen("tcp", address, config)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	defer listener.Close()

	connection, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("accept connection: %w", err)
	}
	defer connection.Close()
	return ServeConnection(connection, response)
}

func ServeConnection(connection net.Conn, response []byte) error {
	session := NewSession(connection)
	for {
		message, err := session.Receive()
		if err != nil {
			return fmt.Errorf("receive message: %w", err)
		}

		switch message.Type {
		case protocol.MessageTypeData:
			if err := session.Send(protocol.NewMessage(protocol.MessageTypeData, response)); err != nil {
				return fmt.Errorf("send response: %w", err)
			}
		case protocol.MessageTypeHeartbeat:
			if len(message.Payload) != 0 {
				return fmt.Errorf("heartbeat payload must be empty")
			}
			if err := session.Send(protocol.NewMessage(protocol.MessageTypeHeartbeatAck, nil)); err != nil {
				return fmt.Errorf("send heartbeat response: %w", err)
			}
		case protocol.MessageTypeShutdown:
			if len(message.Payload) != 0 {
				return fmt.Errorf("shutdown payload must be empty")
			}
			return nil
		case protocol.MessageTypeHeartbeatAck:
			return fmt.Errorf("unexpected heartbeat acknowledgement")
		}
	}
}

func Exchange(address string, config *tls.Config, payload []byte) ([]byte, error) {
	session, err := Dial(address, config)
	if err != nil {
		return nil, err
	}
	defer session.Close()

	if err := session.Send(protocol.NewMessage(protocol.MessageTypeData, payload)); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	response, err := session.Receive()
	if err != nil {
		return nil, fmt.Errorf("receive response: %w", err)
	}
	if response.Type != protocol.MessageTypeData {
		return nil, fmt.Errorf("unexpected response type: %d", response.Type)
	}
	return response.Payload, nil
}

func Dial(address string, config *tls.Config) (*Session, error) {
	config, err := secureConfig(config)
	if err != nil {
		return nil, err
	}

	dialer := tls.Dialer{Config: config, NetDialer: &net.Dialer{Timeout: DialTimeout}}
	connection, err := dialer.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", address, err)
	}
	return NewSession(connection), nil
}

func secureConfig(config *tls.Config) (*tls.Config, error) {
	if config == nil {
		return nil, ErrTLSConfig
	}
	if config.MinVersion != 0 && config.MinVersion < tls.VersionTLS13 {
		return nil, ErrTLSConfig
	}
	secure := config.Clone()
	secure.MinVersion = tls.VersionTLS13
	return secure, nil
}

func readFrame(connection net.Conn) ([]byte, error) {
	buffer := make([]byte, 0, 4096)
	return readFrameBuffered(connection, &buffer)
}

func readFrameBuffered(connection net.Conn, buffer *[]byte) ([]byte, error) {
	chunk := make([]byte, 4096)

	for {
		payload, consumed, decodeErr := protocol.DecodeFrame(*buffer)
		if decodeErr == nil {
			*buffer = (*buffer)[consumed:]
			return payload, nil
		}
		if !errors.Is(decodeErr, protocol.ErrIncompleteFrame) {
			return nil, decodeErr
		}

		read, err := connection.Read(chunk)
		if read > 0 {
			*buffer = append(*buffer, chunk[:read]...)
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
