package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/protocol"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

const DefaultTimeout = 10 * time.Second

var ErrInvalidConfig = errors.New("client configuration is invalid")

type Config struct {
	ServerAddress     string
	TLSConfig         *tls.Config
	Identity          *identity.KeyPair
	Gateway           string
	Timeout           time.Duration
	HeartbeatInterval time.Duration
}

type Result struct {
	GatewayFingerprint string
}

type Agent struct{ config Config }

func New(config Config) (*Agent, error) {
	if config.ServerAddress == "" || config.TLSConfig == nil || config.Identity == nil || config.Gateway == "" || config.Timeout <= 0 || config.HeartbeatInterval <= 0 {
		return nil, ErrInvalidConfig
	}
	return &Agent{config: config}, nil
}

func (agent *Agent) Run(ctx context.Context) (Result, error) {
	if ctx == nil {
		return Result{}, ErrInvalidConfig
	}
	session, err := transport.Dial(agent.config.ServerAddress, agent.config.TLSConfig)
	if err != nil {
		return Result{}, fmt.Errorf("connect client to server: %w", err)
	}
	defer session.Close()
	type registrationResult struct {
		result Result
		err    error
	}
	completed := make(chan registrationResult, 1)
	go func() {
		result, err := agent.registerAndAssociate(session)
		completed <- registrationResult{result: result, err: err}
	}()
	var result Result
	select {
	case completedResult := <-completed:
		if completedResult.err != nil {
			return Result{}, completedResult.err
		}
		result = completedResult.result
	case <-ctx.Done():
		_ = session.Abort()
		<-completed
		return Result{}, ctx.Err()
	}
	if err := session.SetDeadline(time.Time{}); err != nil {
		return Result{}, err
	}
	ticker := time.NewTicker(agent.config.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return result, session.Close()
		case <-ticker.C:
			if err := session.Heartbeat(); err != nil {
				return Result{}, err
			}
		}
	}
}

func (agent *Agent) registerAndAssociate(session *transport.Session) (Result, error) {
	if err := session.SetDeadline(time.Now().Add(agent.config.Timeout)); err != nil {
		return Result{}, err
	}
	var requestID [protocol.RegistrationRequestIDSize]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		return Result{}, err
	}
	requestPayload, err := protocol.EncodeClientRegisterRequest(protocol.ClientRegisterRequest{RequestID: requestID, PublicKey: agent.config.Identity.PublicKey()})
	if err != nil {
		return Result{}, err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientRegisterRequest, requestPayload)); err != nil {
		return Result{}, err
	}
	challengeMessage, err := session.Receive()
	if err != nil {
		return Result{}, err
	}
	if challengeMessage.Type != protocol.MessageTypeClientRegisterChallenge {
		return Result{}, fmt.Errorf("unexpected client registration response: %d", challengeMessage.Type)
	}
	challenge, err := protocol.DecodeClientRegisterChallenge(challengeMessage.Payload)
	if err != nil || challenge.RequestID != requestID {
		return Result{}, protocol.ErrInvalidClientMessage
	}
	signature, err := agent.config.Identity.SignClientRegistrationTranscript(requestID[:], challenge.Challenge[:])
	if err != nil {
		return Result{}, err
	}
	proof := protocol.ClientRegisterProof{RequestID: requestID}
	copy(proof.Signature[:], signature)
	proofPayload, err := protocol.EncodeClientRegisterProof(proof)
	if err != nil {
		return Result{}, err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientRegisterProof, proofPayload)); err != nil {
		return Result{}, err
	}
	responseMessage, err := session.Receive()
	if err != nil {
		return Result{}, err
	}
	response, err := protocol.DecodeClientRegisterResponse(responseMessage.Payload)
	if err != nil || response.RequestID != requestID || !response.Accepted {
		return Result{}, fmt.Errorf("client registration rejected: %s", response.Detail)
	}
	associateID := requestID
	associateID[0]++
	associatePayload, err := protocol.EncodeClientAssociateRequest(protocol.ClientAssociateRequest{RequestID: associateID, GatewayFingerprint: agent.config.Gateway})
	if err != nil {
		return Result{}, err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientAssociateRequest, associatePayload)); err != nil {
		return Result{}, err
	}
	associationMessage, err := session.Receive()
	if err != nil {
		return Result{}, err
	}
	association, err := protocol.DecodeClientAssociateResponse(associationMessage.Payload)
	if err != nil || association.RequestID != associateID || !association.Accepted {
		return Result{}, fmt.Errorf("gateway association rejected: %s", association.Detail)
	}
	return Result{GatewayFingerprint: association.GatewayFingerprint}, nil
}
