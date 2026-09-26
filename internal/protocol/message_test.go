package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestMessageRoundTrip(t *testing.T) {
	want := NewMessage(MessageTypeData, []byte("hello"))

	encoded, err := EncodeMessage(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeMessage(encoded)
	if err != nil {
		t.Fatal(err)
	}

	if got.Version != want.Version || got.Type != want.Type || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestMessageValidation(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{name: "short header", data: []byte{MessageVersion}, want: ErrInvalidMessage},
		{name: "unsupported version", data: []byte{2, byte(MessageTypeData), 0, 0, 0, 0}, want: ErrUnsupportedVersion},
		{name: "unknown type", data: []byte{MessageVersion, 99, 0, 0, 0, 0}, want: ErrUnknownMessageType},
		{name: "payload length mismatch", data: []byte{MessageVersion, byte(MessageTypeData), 0, 0, 0, 2, 'a'}, want: ErrInvalidMessage},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := DecodeMessage(test.data)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestMessageRejectsOversizedPayload(t *testing.T) {
	payload := make([]byte, MaxMessagePayload+1)
	_, err := EncodeMessage(NewMessage(MessageTypeData, payload))
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("got %v, want ErrMessageTooLarge", err)
	}

	encoded := make([]byte, messageHeaderSize)
	encoded[0] = MessageVersion
	encoded[1] = byte(MessageTypeData)
	binary.BigEndian.PutUint32(encoded[2:], MaxMessagePayload+1)
	_, err = DecodeMessage(encoded)
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("got %v, want ErrMessageTooLarge", err)
	}
}
