package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestGatewayRegistrationMessagesRoundTrip(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var requestID [RegistrationRequestIDSize]byte
	requestID[0] = 1
	request := GatewayRegisterRequest{RequestID: requestID, PublicKey: privateKey.Public().(ed25519.PublicKey)}
	payload, err := EncodeGatewayRegisterRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	gotRequest, err := DecodeGatewayRegisterRequest(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRequest.PublicKey, request.PublicKey) || gotRequest.RequestID != requestID {
		t.Fatalf("got %#v, want %#v", gotRequest, request)
	}

	response := GatewayRegisterResponse{RequestID: requestID, Accepted: true, Fingerprint: string(bytes.Repeat([]byte("a"), 64)), Detail: "registered"}
	payload, err = EncodeGatewayRegisterResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	gotResponse, err := DecodeGatewayRegisterResponse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotResponse != response {
		t.Fatalf("got %#v, want %#v", gotResponse, response)
	}
}

func TestGatewayRegistrationRejectsMalformedAndOversizedMessages(t *testing.T) {
	if _, err := DecodeGatewayRegisterRequest(make([]byte, 1)); !errors.Is(err, ErrInvalidRegistration) {
		t.Fatalf("got %v, want ErrInvalidRegistration", err)
	}
	var requestID [RegistrationRequestIDSize]byte
	requestID[0] = 1
	if _, err := EncodeGatewayRegisterRequest(GatewayRegisterRequest{RequestID: requestID, PublicKey: make([]byte, ed25519.PublicKeySize-1)}); !errors.Is(err, ErrInvalidRegistration) {
		t.Fatalf("got %v, want ErrInvalidRegistration", err)
	}
	if _, err := EncodeGatewayRegisterResponse(GatewayRegisterResponse{RequestID: requestID, Detail: string(make([]byte, RegistrationMaxErrorSize+1))}); !errors.Is(err, ErrRegistrationTooLarge) {
		t.Fatalf("got %v, want ErrRegistrationTooLarge", err)
	}
	if _, err := DecodeGatewayRegisterResponse(append(requestID[:], []byte{0, 2, 'x', 'y', 0, 0}...)); !errors.Is(err, ErrInvalidRegistration) {
		t.Fatalf("got %v, want ErrInvalidRegistration", err)
	}
}
