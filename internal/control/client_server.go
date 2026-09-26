package control

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/protocol"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func (server *Server) handleClientSession(session *transport.Session, requestMessage protocol.Message) error {
	if server.ClientRegistry == nil {
		return fmt.Errorf("client registration is not configured")
	}
	var fingerprint string
	registered := false
	var registration *ClientRegistration
	defer func() {
		if registration != nil && !registered {
			server.ClientRegistry.RollbackRegistration(registration)
		}
		if registered {
			server.ClientRegistry.Unregister(fingerprint, session)
		}
	}()

	request, err := protocol.DecodeClientRegisterRequest(requestMessage.Payload)
	if err != nil {
		return sendClientRegistrationError(session, request.RequestID, err)
	}
	fingerprint, err = identity.Fingerprint(request.PublicKey)
	if err != nil {
		return sendClientRegistrationError(session, request.RequestID, err)
	}
	if !server.ClientRegistry.IsTrusted(fingerprint) {
		return sendClientRegistrationError(session, request.RequestID, ErrClientNotTrusted)
	}
	var challenge protocol.ClientRegisterChallenge
	challenge.RequestID = request.RequestID
	if _, err := rand.Read(challenge.Challenge[:]); err != nil {
		return err
	}
	challengePayload, err := protocol.EncodeClientRegisterChallenge(challenge)
	if err != nil {
		return err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientRegisterChallenge, challengePayload)); err != nil {
		return err
	}
	proofMessage, err := session.Receive()
	if err != nil {
		return err
	}
	if proofMessage.Type != protocol.MessageTypeClientRegisterProof {
		return sendClientRegistrationError(session, request.RequestID, protocol.ErrInvalidClientMessage)
	}
	proof, err := protocol.DecodeClientRegisterProof(proofMessage.Payload)
	if err != nil {
		return sendClientRegistrationError(session, request.RequestID, err)
	}
	if proof.RequestID != request.RequestID {
		return sendClientRegistrationError(session, request.RequestID, protocol.ErrInvalidClientMessage)
	}
	if err := identity.VerifyClientRegistrationTranscript(request.PublicKey, request.RequestID[:], challenge.Challenge[:], proof.Signature[:]); err != nil {
		return sendClientRegistrationError(session, request.RequestID, err)
	}
	registration, err = server.ClientRegistry.BeginRegistration(request.PublicKey, session)
	if err != nil {
		return sendClientRegistrationError(session, request.RequestID, err)
	}
	responsePayload, err := protocol.EncodeClientRegisterResponse(protocol.ClientRegisterResponse{RequestID: request.RequestID, Accepted: true, Fingerprint: fingerprint, Detail: "registered"})
	if err != nil {
		return err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientRegisterResponse, responsePayload)); err != nil {
		return err
	}
	if err := session.SetDeadline(time.Time{}); err != nil {
		return err
	}
	registered = true
	if registration.previous != nil {
		_ = registration.previous.Session.Close()
	}
	return server.serveClient(session, fingerprint)
}

func (server *Server) serveClient(session *transport.Session, clientFingerprint string) error {
	for {
		if err := session.SetDeadline(time.Now().Add(server.RegisteredReadTimeout)); err != nil {
			return err
		}
		message, err := session.Receive()
		if err != nil {
			return err
		}
		switch message.Type {
		case protocol.MessageTypeClientAssociateRequest:
			request, err := protocol.DecodeClientAssociateRequest(message.Payload)
			if err != nil {
				return err
			}
			response := protocol.ClientAssociateResponse{RequestID: request.RequestID, GatewayFingerprint: request.GatewayFingerprint}
			if !server.ClientRegistry.IsAuthorized(clientFingerprint, request.GatewayFingerprint) {
				response.Detail = ErrAssociationUnauthorized.Error()
			} else if !server.Registry.IsRegistered(request.GatewayFingerprint) {
				response.Detail = "gateway is offline"
			} else {
				response.Accepted = true
				response.Detail = "associated"
			}
			payload, encodeErr := protocol.EncodeClientAssociateResponse(response)
			if encodeErr != nil {
				return encodeErr
			}
			if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientAssociateResponse, payload)); err != nil {
				return err
			}
		case protocol.MessageTypeHeartbeat:
			if len(message.Payload) != 0 {
				return protocol.ErrInvalidMessage
			}
			if err := session.Send(protocol.NewMessage(protocol.MessageTypeHeartbeatAck, nil)); err != nil {
				return err
			}
		case protocol.MessageTypeShutdown:
			return nil
		default:
			return fmt.Errorf("unexpected client message type: %d", message.Type)
		}
	}
}

func sendClientRegistrationError(session *transport.Session, requestID [protocol.RegistrationRequestIDSize]byte, reason error) error {
	if isZeroRequestID(requestID) {
		return reason
	}
	payload, err := protocol.EncodeClientRegisterResponse(protocol.ClientRegisterResponse{RequestID: requestID, Detail: reason.Error()})
	if err != nil {
		return err
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeClientRegisterResponse, payload)); err != nil {
		return err
	}
	return reason
}
