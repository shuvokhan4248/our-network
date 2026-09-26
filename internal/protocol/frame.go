package protocol

import (
	"encoding/binary"
	"errors"
)

const MaxFrameSize = 1 << 20

var (
	ErrFrameTooLarge   = errors.New("frame exceeds maximum size")
	ErrIncompleteFrame = errors.New("incomplete frame")
)

// EncodeFrame adds a 4-byte length header to a message.
func EncodeFrame(payload []byte) ([]byte, error) {
	if len(payload) > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}

	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)

	return frame, nil
}

// DecodeFrame extracts one complete message from a frame.
func DecodeFrame(data []byte) ([]byte, int, error) {
	if len(data) < 4 {
		return nil, 0, ErrIncompleteFrame
	}

	size := binary.BigEndian.Uint32(data[:4])
	if size > MaxFrameSize {
		return nil, 0, ErrFrameTooLarge
	}

	total := 4 + int(size)
	if len(data) < total {
		return nil, 0, ErrIncompleteFrame
	}

	payload := make([]byte, int(size))
	copy(payload, data[4:total])

	return payload, total, nil
}
