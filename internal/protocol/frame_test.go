package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	message := []byte("hello our network")

	frame, err := EncodeFrame(message)
	if err != nil {
		t.Fatal(err)
	}

	got, consumed, err := DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, message) {
		t.Fatalf("got %q, want %q", got, message)
	}

	if consumed != len(frame) {
		t.Fatalf("consumed %d bytes, want %d", consumed, len(frame))
	}
}

func TestIncompleteFrame(t *testing.T) {
	_, _, err := DecodeFrame([]byte{0, 0})
	if !errors.Is(err, ErrIncompleteFrame) {
		t.Fatalf("got %v, want ErrIncompleteFrame", err)
	}
}

func TestFrameTooLarge(t *testing.T) {
	payload := make([]byte, MaxFrameSize+1)
	_, err := EncodeFrame(payload)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}

func TestRejectOversizedHeader(t *testing.T) {
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, MaxFrameSize+1)

	_, _, err := DecodeFrame(header)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}
