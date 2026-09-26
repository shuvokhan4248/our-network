package protocol

import (
	"encoding/hex"
	"errors"
)

const ClientGatewayFingerprintSize = 64

var ErrInvalidClientMessage = errors.New("invalid client control message")

type ClientRegisterRequest = GatewayRegisterRequest
type ClientRegisterChallenge = GatewayRegisterChallenge
type ClientRegisterProof = GatewayRegisterProof
type ClientRegisterResponse = GatewayRegisterResponse

type ClientAssociateRequest struct {
	RequestID          [RegistrationRequestIDSize]byte
	GatewayFingerprint string
}

type ClientAssociateResponse struct {
	RequestID          [RegistrationRequestIDSize]byte
	Accepted           bool
	GatewayFingerprint string
	Detail             string
}

func EncodeClientRegisterRequest(request ClientRegisterRequest) ([]byte, error) {
	return EncodeGatewayRegisterRequest(request)
}

func DecodeClientRegisterRequest(payload []byte) (ClientRegisterRequest, error) {
	return DecodeGatewayRegisterRequest(payload)
}

func EncodeClientRegisterChallenge(challenge ClientRegisterChallenge) ([]byte, error) {
	return EncodeGatewayRegisterChallenge(challenge)
}

func DecodeClientRegisterChallenge(payload []byte) (ClientRegisterChallenge, error) {
	return DecodeGatewayRegisterChallenge(payload)
}

func EncodeClientRegisterProof(proof ClientRegisterProof) ([]byte, error) {
	return EncodeGatewayRegisterProof(proof)
}

func DecodeClientRegisterProof(payload []byte) (ClientRegisterProof, error) {
	return DecodeGatewayRegisterProof(payload)
}

func EncodeClientRegisterResponse(response ClientRegisterResponse) ([]byte, error) {
	return EncodeGatewayRegisterResponse(response)
}

func DecodeClientRegisterResponse(payload []byte) (ClientRegisterResponse, error) {
	return DecodeGatewayRegisterResponse(payload)
}

func EncodeClientAssociateRequest(request ClientAssociateRequest) ([]byte, error) {
	if isZero(request.RequestID[:]) || !validClientGatewayFingerprint(request.GatewayFingerprint) {
		return nil, ErrInvalidClientMessage
	}
	payload := make([]byte, RegistrationRequestIDSize+ClientGatewayFingerprintSize)
	copy(payload, request.RequestID[:])
	copy(payload[RegistrationRequestIDSize:], request.GatewayFingerprint)
	return payload, nil
}

func DecodeClientAssociateRequest(payload []byte) (ClientAssociateRequest, error) {
	if len(payload) != RegistrationRequestIDSize+ClientGatewayFingerprintSize {
		return ClientAssociateRequest{}, ErrInvalidClientMessage
	}
	var request ClientAssociateRequest
	copy(request.RequestID[:], payload)
	request.GatewayFingerprint = string(payload[RegistrationRequestIDSize:])
	if isZero(request.RequestID[:]) || !validClientGatewayFingerprint(request.GatewayFingerprint) {
		return ClientAssociateRequest{}, ErrInvalidClientMessage
	}
	return request, nil
}

func EncodeClientAssociateResponse(response ClientAssociateResponse) ([]byte, error) {
	if isZero(response.RequestID[:]) || len(response.Detail) > RegistrationMaxErrorSize {
		return nil, ErrInvalidClientMessage
	}
	if response.Accepted && !validClientGatewayFingerprint(response.GatewayFingerprint) {
		return nil, ErrInvalidClientMessage
	}
	if len(response.GatewayFingerprint) > ClientGatewayFingerprintSize {
		return nil, ErrInvalidClientMessage
	}
	payload := make([]byte, RegistrationRequestIDSize+1+1+len(response.GatewayFingerprint)+2+len(response.Detail))
	copy(payload, response.RequestID[:])
	if response.Accepted {
		payload[RegistrationRequestIDSize] = 1
	}
	payload[RegistrationRequestIDSize+1] = byte(len(response.GatewayFingerprint))
	offset := RegistrationRequestIDSize + 2
	copy(payload[offset:], response.GatewayFingerprint)
	offset += len(response.GatewayFingerprint)
	payload[offset] = byte(len(response.Detail) >> 8)
	payload[offset+1] = byte(len(response.Detail))
	copy(payload[offset+2:], response.Detail)
	return payload, nil
}

func DecodeClientAssociateResponse(payload []byte) (ClientAssociateResponse, error) {
	if len(payload) < RegistrationRequestIDSize+4 {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	var response ClientAssociateResponse
	copy(response.RequestID[:], payload)
	if isZero(response.RequestID[:]) || payload[RegistrationRequestIDSize] > 1 {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	fingerprintSize := int(payload[RegistrationRequestIDSize+1])
	if fingerprintSize > ClientGatewayFingerprintSize {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	offset := RegistrationRequestIDSize + 2
	if len(payload) < offset+fingerprintSize+2 {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	response.Accepted = payload[RegistrationRequestIDSize] == 1
	response.GatewayFingerprint = string(payload[offset : offset+fingerprintSize])
	if response.Accepted && !validClientGatewayFingerprint(response.GatewayFingerprint) {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	offset += fingerprintSize
	detailSize := int(payload[offset])<<8 | int(payload[offset+1])
	if detailSize > RegistrationMaxErrorSize || len(payload) != offset+2+detailSize {
		return ClientAssociateResponse{}, ErrInvalidClientMessage
	}
	response.Detail = string(payload[offset+2:])
	return response, nil
}

func validClientGatewayFingerprint(value string) bool {
	if len(value) != ClientGatewayFingerprintSize {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
