package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestClientAssociationMessageRoundTrip(t *testing.T) {
	request := ClientAssociateRequest{GatewayFingerprint: strings.Repeat("a", ClientGatewayFingerprintSize)}
	request.RequestID[0] = 1
	payload, err := EncodeClientAssociateRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeClientAssociateRequest(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got != request {
		t.Fatalf("got %#v, want %#v", got, request)
	}

	response := ClientAssociateResponse{RequestID: request.RequestID, Accepted: true, GatewayFingerprint: request.GatewayFingerprint, Detail: "associated"}
	payload, err = EncodeClientAssociateResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	gotResponse, err := DecodeClientAssociateResponse(payload)
	if err != nil {
		t.Fatal(err)
	}
	if gotResponse != response {
		t.Fatalf("got %#v, want %#v", gotResponse, response)
	}
}

func TestClientAssociationRejectsMalformedRequest(t *testing.T) {
	if _, err := DecodeClientAssociateRequest(make([]byte, 2)); !errors.Is(err, ErrInvalidClientMessage) {
		t.Fatalf("got %v, want ErrInvalidClientMessage", err)
	}
	request := ClientAssociateRequest{}
	request.RequestID[0] = 1
	if _, err := EncodeClientAssociateRequest(request); !errors.Is(err, ErrInvalidClientMessage) {
		t.Fatalf("got %v, want ErrInvalidClientMessage", err)
	}
}
