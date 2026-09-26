package gateway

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

const DefaultHeartbeatInterval = 30 * time.Second

var ErrInvalidConfig = errors.New("gateway configuration is invalid")

type Config struct {
	ServerAddress       string
	TLSConfig           *tls.Config
	HeartbeatInterval   time.Duration
	Identity            *identity.KeyPair
	RegistrationTimeout time.Duration
}

type Agent struct {
	config Config
}

func New(config Config) (*Agent, error) {
	if config.ServerAddress == "" || config.TLSConfig == nil || config.HeartbeatInterval <= 0 {
		return nil, ErrInvalidConfig
	}
	if config.Identity != nil && config.RegistrationTimeout <= 0 {
		return nil, ErrInvalidConfig
	}
	return &Agent{config: config}, nil
}

func (agent *Agent) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}

	session, err := transport.Dial(agent.config.ServerAddress, agent.config.TLSConfig)
	if err != nil {
		return fmt.Errorf("connect gateway to server: %w", err)
	}
	if agent.config.Identity != nil {
		if err := agent.registerWithContext(ctx, session); err != nil {
			_ = session.Close()
			return err
		}
	}

	ticker := time.NewTicker(agent.config.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if err := session.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("close gateway session: %w", err)
			}
			return nil
		case <-ticker.C:
			if err := session.Heartbeat(); err != nil {
				_ = session.Close()
				return fmt.Errorf("gateway heartbeat: %w", err)
			}
		}
	}
}

func (agent *Agent) registerWithContext(ctx context.Context, session *transport.Session) error {
	result := make(chan error, 1)
	go func() { result <- agent.register(ctx, session) }()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		_ = session.Abort()
		<-result
		return ctx.Err()
	}
}

func (agent *Agent) register(ctx context.Context, session *transport.Session) error {
	if err := session.SetDeadline(time.Now().Add(agent.config.RegistrationTimeout)); err != nil {
		return err
	}
	var requestID [protocol.RegistrationRequestIDSize]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return fmt.Errorf("generate registration request ID: %w", err)
	}
	requestPayload, err := protocol.EncodeGatewayRegisterRequest(protocol.GatewayRegisterRequest{
		RequestID: requestID,
		PublicKey: agent.config.Identity.PublicKey(),
	})
	if err != nil {
		return fmt.Errorf("encode registration request: %w", err)
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterRequest, requestPayload)); err != nil {
		return fmt.Errorf("send registration request: %w", err)
	}
	challengeMessage, err := session.Receive()
	if err != nil {
		return fmt.Errorf("receive registration challenge: %w", err)
	}
	if challengeMessage.Type != protocol.MessageTypeGatewayRegisterChallenge {
		return fmt.Errorf("unexpected registration response type: %d", challengeMessage.Type)
	}
	challenge, err := protocol.DecodeGatewayRegisterChallenge(challengeMessage.Payload)
	if err != nil {
		return fmt.Errorf("decode registration challenge: %w", err)
	}
	if challenge.RequestID != requestID {
		return protocol.ErrInvalidRegistration
	}
	signature, err := agent.config.Identity.SignRegistrationTranscript(requestID[:], challenge.Challenge[:])
	if err != nil {
		return fmt.Errorf("sign registration challenge: %w", err)
	}
	var proof protocol.GatewayRegisterProof
	proof.RequestID = requestID
	copy(proof.Signature[:], signature)
	proofPayload, err := protocol.EncodeGatewayRegisterProof(proof)
	if err != nil {
		return fmt.Errorf("encode registration proof: %w", err)
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterProof, proofPayload)); err != nil {
		return fmt.Errorf("send registration proof: %w", err)
	}
	responseMessage, err := session.Receive()
	if err != nil {
		return fmt.Errorf("receive registration response: %w", err)
	}
	if responseMessage.Type != protocol.MessageTypeGatewayRegisterResponse {
		return fmt.Errorf("unexpected registration response type: %d", responseMessage.Type)
	}
	response, err := protocol.DecodeGatewayRegisterResponse(responseMessage.Payload)
	if err != nil {
		return fmt.Errorf("decode registration response: %w", err)
	}
	if response.RequestID != requestID || !response.Accepted {
		return fmt.Errorf("gateway registration rejected: %s", response.Detail)
	}
	if err := session.SetDeadline(time.Time{}); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}
