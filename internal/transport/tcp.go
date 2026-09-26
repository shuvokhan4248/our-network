package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/shuvokhan4248/our-network/internal/protocol"
)

const (
	DefaultAddress           = "127.0.0.1:9000"
	DialTimeout              = 5 * time.Second
	HandshakeTimeout         = 5 * time.Second
	MaxConcurrentConnections = 128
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

func (session *Session) SetDeadline(deadline time.Time) error {
	return session.connection.SetDeadline(deadline)
}

func (session *Session) Abort() error {
	return session.connection.Close()
}

type TLSListener struct {
	listener    net.Listener
	initialized bool
}

func NewTLSListener(listener net.Listener, config *tls.Config) (*TLSListener, error) {
	if listener == nil {
		return nil, errors.New("nil listener")
	}
	config, err := secureConfig(config)
	if err != nil {
		return nil, err
	}
	return &TLSListener{listener: tls.NewListener(listener, config), initialized: true}, nil
}

func (listener *TLSListener) Accept() (net.Conn, error) {
	if listener == nil || !listener.initialized {
		return nil, errors.New("uninitialized TLS listener")
	}
	return listener.listener.Accept()
}

func (listener *TLSListener) Close() error {
	if listener == nil || !listener.initialized {
		return nil
	}
	return listener.listener.Close()
}

func (listener *TLSListener) Addr() net.Addr {
	if listener == nil || !listener.initialized {
		return nil
	}
	return listener.listener.Addr()
}

func (listener *TLSListener) IsTLSListener() bool {
	return listener != nil && listener.initialized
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

func ListenAndServe(ctx context.Context, address string, config *tls.Config, handler func(*Session) error) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	tlsListener, err := NewTLSListener(listener, config)
	if err != nil {
		_ = listener.Close()
		return err
	}
	return ServeListener(ctx, tlsListener, handler)
}

func ServeListener(ctx context.Context, listener net.Listener, handler func(*Session) error) error {
	return serveListener(ctx, listener, handler, false)
}

func ServeTLSListener(ctx context.Context, listener *TLSListener, handler func(*Session) error) error {
	if listener == nil || !listener.IsTLSListener() {
		return errors.New("uninitialized TLS listener")
	}
	return serveListener(ctx, listener, handler, true)
}

func serveListener(ctx context.Context, listener net.Listener, handler func(*Session) error, requireTLS bool) error {
	if ctx == nil || listener == nil || handler == nil {
		return errors.New("invalid listener server configuration")
	}
	defer listener.Close()
	connectionSlots := make(chan struct{}, MaxConcurrentConnections)
	var waitGroup sync.WaitGroup
	var activeConnections sync.Map
	shutdown := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			activeConnections.Range(func(key, _ any) bool {
				_ = key.(net.Conn).Close()
				return true
			})
		case <-shutdown:
		}
	}()
	defer close(shutdown)

	for {
		connection, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				waitGroup.Wait()
				return nil
			default:
				waitGroup.Wait()
				return fmt.Errorf("accept connection: %w", err)
			}
		}
		select {
		case connectionSlots <- struct{}{}:
		default:
			_ = connection.Close()
			continue
		}
		activeConnections.Store(connection, struct{}{})
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			defer func() { <-connectionSlots }()
			defer activeConnections.Delete(connection)
			if tlsConnection, ok := connection.(*tls.Conn); ok {
				_ = tlsConnection.SetDeadline(time.Now().Add(HandshakeTimeout))
				if err := tlsConnection.HandshakeContext(ctx); err != nil {
					_ = connection.Close()
					return
				}
				_ = tlsConnection.SetDeadline(time.Time{})
			} else if requireTLS {
				_ = connection.Close()
				return
			}
			_ = handler(NewSession(connection))
			_ = connection.Close()
		}()
	}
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
