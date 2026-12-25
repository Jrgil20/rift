// Package protocol defines the binary framing and JSON message schemas for
// the rift control channel (yamux Stream 1).
package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// Version is the current control protocol version byte.
	Version byte = 0x01

	// MaxControlFrameSize is the maximum allowed JSON payload size in bytes (64 KB).
	MaxControlFrameSize uint32 = 65536

	// HeaderSize is the fixed binary frame header length in bytes:
	// 1B version + 1B message type + 4B big-endian payload length.
	HeaderSize = 6
)

// Control message types.
const (
	MsgRegisterReq    byte = 0x01
	MsgRegisterResp   byte = 0x02
	MsgPing           byte = 0x03
	MsgPong           byte = 0x04
	MsgShutdownNotice byte = 0x05
)

// Error codes returned in RegisterResp.ErrorCode.
const (
	ErrCodeUnauthorized   = "ERR_UNAUTHORIZED"
	ErrCodeResourceInUse  = "ERR_RESOURCE_IN_USE"
	ErrCodeInvalidRequest = "ERR_INVALID_REQUEST"
	ErrCodeMaxTunnels     = "ERR_MAX_TUNNELS"
	ErrCodeInternal       = "ERR_INTERNAL"
)

// Sentinel errors for control frame encoding, decoding, and validation.
var (
	ErrInvalidVersion = errors.New("protocol: invalid version")
	ErrFrameTooLarge  = errors.New("protocol: frame payload exceeds max size")
	ErrUnknownMsgType = errors.New("protocol: unknown message type")
	ErrInvalidPayload = errors.New("protocol: invalid payload")
)

// RegisterReq is sent by a client to request a new L4 or L7 tunnel.
type RegisterReq struct {
	Mode          string `json:"mode"`
	Subdomain     string `json:"subdomain"`
	RemotePort    int    `json:"remote_port"`
	ClientVersion string `json:"client_version"`
}

// RegisterResp is sent by the server in response to a RegisterReq.
type RegisterResp struct {
	OK               bool   `json:"ok"`
	AssignedEndpoint string `json:"assigned_endpoint"`
	SessionID        string `json:"session_id"`
	Takeover         bool   `json:"takeover"`
	ErrorCode        string `json:"error_code"`
	ErrorMsg         string `json:"error_msg"`
}

// Ping is an application-layer heartbeat message carrying a monotonic or wall timestamp.
type Ping struct {
	TimestampNS int64 `json:"timestamp_ns"`
}

// Pong is the response to a Ping carrying the echoed timestamp.
type Pong struct {
	TimestampNS int64 `json:"timestamp_ns"`
}

// ShutdownNotice signals graceful draining before closing the control session.
type ShutdownNotice struct {
	Reason string `json:"reason,omitempty"`
}

func isValidMsgType(msgType byte) bool {
	switch msgType {
	case MsgRegisterReq, MsgRegisterResp, MsgPing, MsgPong, MsgShutdownNotice:
		return true
	default:
		return false
	}
}

// WriteFrame serializes payload as JSON and writes a framed control message to w.
func WriteFrame(w io.Writer, msgType byte, payload any) error {
	if !isValidMsgType(msgType) {
		return fmt.Errorf("%w: 0x%02x", ErrUnknownMsgType, msgType)
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}

	payloadLen := len(data)
	if payloadLen < 0 || payloadLen > int(MaxControlFrameSize) {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, payloadLen, MaxControlFrameSize)
	}

	frame := make([]byte, HeaderSize+payloadLen)
	frame[0] = Version
	frame[1] = msgType
	binary.BigEndian.PutUint32(frame[2:HeaderSize], uint32(payloadLen))
	copy(frame[HeaderSize:], data)

	written, err := w.Write(frame)
	if err != nil {
		return fmt.Errorf("write frame: %w", err)
	}
	if written != len(frame) {
		return fmt.Errorf("write frame: %w", io.ErrShortWrite)
	}
	return nil
}

// ReadFrame reads and validates a single control frame from r, returning its
// message type and raw JSON payload bytes.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var header [HeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, fmt.Errorf("read frame header: %w", err)
	}

	if header[0] != Version {
		return 0, nil, fmt.Errorf("%w: 0x%02x", ErrInvalidVersion, header[0])
	}

	msgType := header[1]
	if !isValidMsgType(msgType) {
		return 0, nil, fmt.Errorf("%w: 0x%02x", ErrUnknownMsgType, msgType)
	}

	length := binary.BigEndian.Uint32(header[2:HeaderSize])
	if length > MaxControlFrameSize {
		return 0, nil, fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, length, MaxControlFrameSize)
	}

	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, fmt.Errorf("read frame payload: %w", err)
		}
	}

	return msgType, payload, nil
}

// Decode unmarshals a JSON payload into T, wrapping decode failures with ErrInvalidPayload.
func Decode[T any](data []byte) (T, error) {
	var v T
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return v, fmt.Errorf("%w: null JSON payload", ErrInvalidPayload)
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, fmt.Errorf("%w: %w", ErrInvalidPayload, err)
	}
	return v, nil
}
