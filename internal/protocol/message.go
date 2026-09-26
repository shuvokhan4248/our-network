package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	MessageVersion    = 1
	messageHeaderSize = 6
	MaxMessagePayload = 64 << 10
)

type MessageType uint8

const (
	MessageTypeData MessageType = iota + 1
	MessageTypeHeartbeat
	MessageTypeHeartbeatAck
	MessageTypeShutdown
	MessageTypeGatewayRegisterRequest
	MessageTypeGatewayRegisterChallenge
	MessageTypeGatewayRegisterProof
	MessageTypeGatewayRegisterResponse
	MessageTypeControlError
	MessageTypeClientRegisterRequest
	MessageTypeClientRegisterChallenge
	MessageTypeClientRegisterProof
	MessageTypeClientRegisterResponse
	MessageTypeClientAssociateRequest
	MessageTypeClientAssociateResponse
)

type Message struct {
	Version uint8
	Type    MessageType
	Payload []byte
}

var (
	ErrInvalidMessage     = errors.New("invalid protocol message")
	ErrUnsupportedVersion = errors.New("unsupported protocol version")
	ErrUnknownMessageType = errors.New("unknown protocol message type")
	ErrMessageTooLarge    = errors.New("protocol message payload exceeds maximum size")
)

func NewMessage(messageType MessageType, payload []byte) Message {
	return Message{Version: MessageVersion, Type: messageType, Payload: payload}
}

func EncodeMessage(message Message) ([]byte, error) {
	if message.Version != MessageVersion {
		return nil, ErrUnsupportedVersion
	}
	if !validMessageType(message.Type) {
		return nil, ErrUnknownMessageType
	}
	if len(message.Payload) > MaxMessagePayload {
		return nil, ErrMessageTooLarge
	}

	encoded := make([]byte, messageHeaderSize+len(message.Payload))
	encoded[0] = message.Version
	encoded[1] = byte(message.Type)
	binary.BigEndian.PutUint32(encoded[2:messageHeaderSize], uint32(len(message.Payload)))
	copy(encoded[messageHeaderSize:], message.Payload)
	return encoded, nil
}

func DecodeMessage(data []byte) (Message, error) {
	if len(data) < messageHeaderSize {
		return Message{}, ErrInvalidMessage
	}

	version := data[0]
	if version != MessageVersion {
		return Message{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, version)
	}

	messageType := MessageType(data[1])
	if !validMessageType(messageType) {
		return Message{}, fmt.Errorf("%w: %d", ErrUnknownMessageType, messageType)
	}

	payloadSize := binary.BigEndian.Uint32(data[2:messageHeaderSize])
	if payloadSize > MaxMessagePayload {
		return Message{}, ErrMessageTooLarge
	}
	if int(payloadSize) != len(data)-messageHeaderSize {
		return Message{}, ErrInvalidMessage
	}

	payload := make([]byte, payloadSize)
	copy(payload, data[messageHeaderSize:])
	return Message{Version: version, Type: messageType, Payload: payload}, nil
}

func validMessageType(messageType MessageType) bool {
	return messageType >= MessageTypeData && messageType <= MessageTypeClientAssociateResponse
}
