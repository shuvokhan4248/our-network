package control

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/protocol"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

const (
	RegistrationTimeout   = 10 * time.Second
	RegistrationDetail    = 256
	RegisteredReadTimeout = 2 * time.Minute
)

var ErrTLSListenerRequired = errors.New("control server requires a transport TLS listener")

type Server struct {
	Registry              *Registry
	ClientRegistry        *ClientRegistry
	TLSConfig             *tls.Config
	RegistrationTimeout   time.Duration
	RegisteredReadTimeout time.Duration
}

type ServerConfig struct {
	RegistrationTimeout   time.Duration
	RegisteredReadTimeout time.Duration
}

func NewServer(registry *Registry, tlsConfig *tls.Config) (*Server, error) {
	return NewServerWithConfig(registry, tlsConfig, ServerConfig{
		RegistrationTimeout:   RegistrationTimeout,
		RegisteredReadTimeout: RegisteredReadTimeout,
	})
}

func NewServerWithConfig(registry *Registry, tlsConfig *tls.Config, serverConfig ServerConfig) (*Server, error) {
	if registry == nil || tlsConfig == nil {
		return nil, errors.New("invalid control server configuration")
	}
	if serverConfig.RegistrationTimeout <= 0 || serverConfig.RegisteredReadTimeout <= 0 {
		return nil, errors.New("control server timeouts must be positive")
	}
	return &Server{
		Registry:              registry,
		TLSConfig:             tlsConfig,
		RegistrationTimeout:   serverConfig.RegistrationTimeout,
		RegisteredReadTimeout: serverConfig.RegisteredReadTimeout,
	}, nil
}

func NewServerWithRegistries(registry *Registry, clients *ClientRegistry, tlsConfig *tls.Config, serverConfig ServerConfig) (*Server, error) {
	server, err := NewServerWithConfig(registry, tlsConfig, serverConfig)
	if err != nil {
		return nil, err
	}
	server.ClientRegistry = clients
	return server, nil
}

func (server *Server) ListenAndServe(ctx context.Context, address string) error {
	return transport.ListenAndServe(ctx, address, server.TLSConfig, server.handleSession)
}

func (server *Server) ServeListener(ctx context.Context, listener net.Listener) error {
	tlsListener, ok := listener.(*transport.TLSListener)
	if !ok || !tlsListener.IsTLSListener() {
		return ErrTLSListenerRequired
	}
	return transport.ServeTLSListener(ctx, tlsListener, server.handleSession)
}

func (server *Server) handleSession(session *transport.Session) error {
	if err := session.SetDeadline(time.Now().Add(server.RegistrationTimeout)); err != nil {
		return err
	}
	firstMessage, err := session.Receive()
	if err != nil {
		return fmt.Errorf("receive initial control message: %w", err)
	}
	switch firstMessage.Type {
	case protocol.MessageTypeGatewayRegisterRequest:
		return server.handleGatewaySession(session, firstMessage)
	case protocol.MessageTypeClientRegisterRequest:
		return server.handleClientSession(session, firstMessage)
	default:
		return fmt.Errorf("unexpected initial control message type: %d", firstMessage.Type)
	}
}

func (server *Server) handleGatewaySession(session *transport.Session, requestMessage protocol.Message) error {
	var fingerprint string
	registered := false
	var registration *Registration
	defer func() {
		if registration != nil && !registered {
			server.Registry.RollbackRegistration(registration)
		}
		if registered {
			_ = server.Registry.Unregister(fingerprint, session)
		}
	}()

	request, err := protocol.DecodeGatewayRegisterRequest(requestMessage.Payload)
	if err != nil {
		return sendRegistrationError(session, request.RequestID, err)
	}
	fingerprint, err = identity.Fingerprint(request.PublicKey)
	if err != nil {
		return sendRegistrationError(session, request.RequestID, err)
	}
	if !server.Registry.IsTrusted(fingerprint) {
		return sendRegistrationError(session, request.RequestID, ErrGatewayNotTrusted)
	}

	var challenge protocol.GatewayRegisterChallenge
	challenge.RequestID = request.RequestID
	if _, err := rand.Read(challenge.Challenge[:]); err != nil {
		return fmt.Errorf("generate registration challenge: %w", err)
	}
	challengePayload, err := protocol.EncodeGatewayRegisterChallenge(challenge)
	if err != nil {
		return err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterChallenge, challengePayload)); err != nil {
		return fmt.Errorf("send registration challenge: %w", err)
	}

	proofMessage, err := session.Receive()
	if err != nil {
		return fmt.Errorf("receive registration proof: %w", err)
	}
	if proofMessage.Type != protocol.MessageTypeGatewayRegisterProof {
		return sendRegistrationError(session, request.RequestID, fmt.Errorf("unexpected proof message type: %d", proofMessage.Type))
	}
	proof, err := protocol.DecodeGatewayRegisterProof(proofMessage.Payload)
	if err != nil {
		return sendRegistrationError(session, request.RequestID, err)
	}
	if proof.RequestID != request.RequestID {
		return sendRegistrationError(session, request.RequestID, protocol.ErrInvalidRegistration)
	}
	if err := identity.VerifyRegistrationTranscript(request.PublicKey, request.RequestID[:], challenge.Challenge[:], proof.Signature[:]); err != nil {
		return sendRegistrationError(session, request.RequestID, err)
	}

	registration, err = server.Registry.BeginRegistration(request.PublicKey, session)
	if err != nil {
		return fmt.Errorf("begin gateway registration: %w", err)
	}
	responsePayload, err := protocol.EncodeGatewayRegisterResponse(protocol.GatewayRegisterResponse{
		RequestID:   request.RequestID,
		Accepted:    true,
		Fingerprint: fingerprint,
		Detail:      "registered",
	})
	if err != nil {
		return err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterResponse, responsePayload)); err != nil {
		return fmt.Errorf("send registration response: %w", err)
	}
	if err := session.SetDeadline(time.Time{}); err != nil {
		return err
	}
	registered = true
	if registration.previous != nil && registration.previous.Session != session {
		_ = registration.previous.Session.Close()
	}
	return server.serveRegistered(session)
}

func (server *Server) serveRegistered(session *transport.Session) error {
	for {
		if err := session.SetDeadline(time.Now().Add(server.RegisteredReadTimeout)); err != nil {
			return err
		}
		message, err := session.Receive()
		if err != nil {
			return err
		}
		switch message.Type {
		case protocol.MessageTypeHeartbeat:
			if len(message.Payload) != 0 {
				return protocol.ErrInvalidMessage
			}
			if err := session.Send(protocol.NewMessage(protocol.MessageTypeHeartbeatAck, nil)); err != nil {
				return err
			}
		case protocol.MessageTypeShutdown:
			if len(message.Payload) != 0 {
				return protocol.ErrInvalidMessage
			}
			return nil
		default:
			return fmt.Errorf("unexpected registered gateway message type: %d", message.Type)
		}
	}
}

func sendRegistrationError(session *transport.Session, requestID [protocol.RegistrationRequestIDSize]byte, reason error) error {
	if isZeroRequestID(requestID) {
		return reason
	}
	detail := reason.Error()
	if len(detail) > RegistrationDetail {
		detail = detail[:RegistrationDetail]
	}
	payload, err := protocol.EncodeGatewayRegisterResponse(protocol.GatewayRegisterResponse{
		RequestID: requestID,
		Detail:    detail,
	})
	if err != nil {
		return err
	}
	if sendErr := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterResponse, payload)); sendErr != nil {
		return fmt.Errorf("send registration error: %w", sendErr)
	}
	return reason
}

func isZeroRequestID(requestID [protocol.RegistrationRequestIDSize]byte) bool {
	for _, value := range requestID {
		if value != 0 {
			return false
		}
	}
	return true
}
