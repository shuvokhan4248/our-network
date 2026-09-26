package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const (
	RegistrationRequestIDSize = 16
	RegistrationChallengeSize = 32
	RegistrationMaxErrorSize  = 256
)

var (
	ErrInvalidRegistration  = errors.New("invalid gateway registration message")
	ErrRegistrationTooLarge = errors.New("gateway registration field exceeds maximum size")
)

type GatewayRegisterRequest struct {
	RequestID [RegistrationRequestIDSize]byte
	PublicKey ed25519.PublicKey
}

type GatewayRegisterChallenge struct {
	RequestID [RegistrationRequestIDSize]byte
	Challenge [RegistrationChallengeSize]byte
}

type GatewayRegisterProof struct {
	RequestID [RegistrationRequestIDSize]byte
	Signature [ed25519.SignatureSize]byte
}

type GatewayRegisterResponse struct {
	RequestID   [RegistrationRequestIDSize]byte
	Accepted    bool
	Fingerprint string
	Detail      string
}

func EncodeGatewayRegisterRequest(request GatewayRegisterRequest) ([]byte, error) {
	if len(request.PublicKey) != ed25519.PublicKeySize || isZero(request.RequestID[:]) {
		return nil, ErrInvalidRegistration
	}
	payload := make([]byte, RegistrationRequestIDSize+ed25519.PublicKeySize)
	copy(payload, request.RequestID[:])
	copy(payload[RegistrationRequestIDSize:], request.PublicKey)
	return payload, nil
}

func DecodeGatewayRegisterRequest(payload []byte) (GatewayRegisterRequest, error) {
	if len(payload) != RegistrationRequestIDSize+ed25519.PublicKeySize {
		return GatewayRegisterRequest{}, ErrInvalidRegistration
	}
	var request GatewayRegisterRequest
	copy(request.RequestID[:], payload)
	request.PublicKey = append(ed25519.PublicKey(nil), payload[RegistrationRequestIDSize:]...)
	if isZero(request.RequestID[:]) {
		return GatewayRegisterRequest{}, ErrInvalidRegistration
	}
	return request, nil
}

func EncodeGatewayRegisterChallenge(challenge GatewayRegisterChallenge) ([]byte, error) {
	if isZero(challenge.RequestID[:]) || isZero(challenge.Challenge[:]) {
		return nil, ErrInvalidRegistration
	}
	payload := make([]byte, RegistrationRequestIDSize+RegistrationChallengeSize)
	copy(payload, challenge.RequestID[:])
	copy(payload[RegistrationRequestIDSize:], challenge.Challenge[:])
	return payload, nil
}

func DecodeGatewayRegisterChallenge(payload []byte) (GatewayRegisterChallenge, error) {
	if len(payload) != RegistrationRequestIDSize+RegistrationChallengeSize {
		return GatewayRegisterChallenge{}, ErrInvalidRegistration
	}
	var challenge GatewayRegisterChallenge
	copy(challenge.RequestID[:], payload)
	copy(challenge.Challenge[:], payload[RegistrationRequestIDSize:])
	if isZero(challenge.RequestID[:]) || isZero(challenge.Challenge[:]) {
		return GatewayRegisterChallenge{}, ErrInvalidRegistration
	}
	return challenge, nil
}

func EncodeGatewayRegisterProof(proof GatewayRegisterProof) ([]byte, error) {
	if isZero(proof.RequestID[:]) || isZero(proof.Signature[:]) {
		return nil, ErrInvalidRegistration
	}
	payload := make([]byte, RegistrationRequestIDSize+ed25519.SignatureSize)
	copy(payload, proof.RequestID[:])
	copy(payload[RegistrationRequestIDSize:], proof.Signature[:])
	return payload, nil
}

func DecodeGatewayRegisterProof(payload []byte) (GatewayRegisterProof, error) {
	if len(payload) != RegistrationRequestIDSize+ed25519.SignatureSize {
		return GatewayRegisterProof{}, ErrInvalidRegistration
	}
	var proof GatewayRegisterProof
	copy(proof.RequestID[:], payload)
	copy(proof.Signature[:], payload[RegistrationRequestIDSize:])
	if isZero(proof.RequestID[:]) || isZero(proof.Signature[:]) {
		return GatewayRegisterProof{}, ErrInvalidRegistration
	}
	return proof, nil
}

func EncodeGatewayRegisterResponse(response GatewayRegisterResponse) ([]byte, error) {
	if isZero(response.RequestID[:]) || len(response.Fingerprint) > 64 || len(response.Detail) > RegistrationMaxErrorSize {
		return nil, ErrRegistrationTooLarge
	}
	if response.Accepted && len(response.Fingerprint) != 64 {
		return nil, ErrInvalidRegistration
	}
	payload := make([]byte, RegistrationRequestIDSize+1+1+len(response.Fingerprint)+2+len(response.Detail))
	copy(payload, response.RequestID[:])
	if response.Accepted {
		payload[RegistrationRequestIDSize] = 1
	}
	payload[RegistrationRequestIDSize+1] = byte(len(response.Fingerprint))
	offset := RegistrationRequestIDSize + 2
	copy(payload[offset:], response.Fingerprint)
	offset += len(response.Fingerprint)
	binary.BigEndian.PutUint16(payload[offset:], uint16(len(response.Detail)))
	copy(payload[offset+2:], response.Detail)
	return payload, nil
}

func DecodeGatewayRegisterResponse(payload []byte) (GatewayRegisterResponse, error) {
	if len(payload) < RegistrationRequestIDSize+4 {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	var response GatewayRegisterResponse
	copy(response.RequestID[:], payload)
	if isZero(response.RequestID[:]) || payload[RegistrationRequestIDSize] > 1 {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	fingerprintSize := int(payload[RegistrationRequestIDSize+1])
	if fingerprintSize > 64 {
		return GatewayRegisterResponse{}, ErrRegistrationTooLarge
	}
	offset := RegistrationRequestIDSize + 2
	if len(payload) < offset+fingerprintSize+2 {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	response.Accepted = payload[RegistrationRequestIDSize] == 1
	response.Fingerprint = string(payload[offset : offset+fingerprintSize])
	if fingerprintSize != 0 && (fingerprintSize != 64 || !validFingerprint(response.Fingerprint)) {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	offset += fingerprintSize
	detailSize := int(binary.BigEndian.Uint16(payload[offset:]))
	if detailSize > RegistrationMaxErrorSize || len(payload) != offset+2+detailSize {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	response.Detail = string(payload[offset+2:])
	if response.Accepted && fingerprintSize != 64 {
		return GatewayRegisterResponse{}, ErrInvalidRegistration
	}
	return response, nil
}

func isZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func validFingerprint(fingerprint string) bool {
	if len(fingerprint) != 64 {
		return false
	}
	_, err := hex.DecodeString(fingerprint)
	return err == nil
}
