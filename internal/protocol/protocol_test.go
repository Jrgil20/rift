package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestWriteReadRoundtrip(t *testing.T) {
	tests := []struct {
		name    string
		msgType byte
		payload any
		verify  func(t *testing.T, data []byte)
	}{
		{
			name:    "RegisterReq",
			msgType: MsgRegisterReq,
			payload: RegisterReq{
				Mode:          "http",
				Subdomain:     "api",
				RemotePort:    0,
				ClientVersion: "1.0.0",
			},
			verify: func(t *testing.T, data []byte) {
				t.Helper()
				got, err := Decode[RegisterReq](data)
				if err != nil {
					t.Fatalf("Decode[RegisterReq] failed: %v", err)
				}
				want := RegisterReq{
					Mode:          "http",
					Subdomain:     "api",
					RemotePort:    0,
					ClientVersion: "1.0.0",
				}
				if got != want {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			},
		},
		{
			name:    "RegisterResp",
			msgType: MsgRegisterResp,
			payload: RegisterResp{
				OK:               true,
				AssignedEndpoint: "api.localhost:8080",
				SessionID:        "c4b1d6f2-1234-4abc-9def-0123456789ab",
				Takeover:         true,
				ErrorCode:        "",
				ErrorMsg:         "",
			},
			verify: func(t *testing.T, data []byte) {
				t.Helper()
				got, err := Decode[RegisterResp](data)
				if err != nil {
					t.Fatalf("Decode[RegisterResp] failed: %v", err)
				}
				want := RegisterResp{
					OK:               true,
					AssignedEndpoint: "api.localhost:8080",
					SessionID:        "c4b1d6f2-1234-4abc-9def-0123456789ab",
					Takeover:         true,
				}
				if got != want {
					t.Fatalf("got %+v, want %+v", got, want)
				}
			},
		},
		{
			name:    "Ping",
			msgType: MsgPing,
			payload: Ping{TimestampNS: 1735161941000000000},
			verify: func(t *testing.T, data []byte) {
				t.Helper()
				got, err := Decode[Ping](data)
				if err != nil {
					t.Fatalf("Decode[Ping] failed: %v", err)
				}
				if got.TimestampNS != 1735161941000000000 {
					t.Fatalf("got TimestampNS=%d, want %d", got.TimestampNS, int64(1735161941000000000))
				}
			},
		},
		{
			name:    "Pong",
			msgType: MsgPong,
			payload: Pong{TimestampNS: 1735161941123456789},
			verify: func(t *testing.T, data []byte) {
				t.Helper()
				got, err := Decode[Pong](data)
				if err != nil {
					t.Fatalf("Decode[Pong] failed: %v", err)
				}
				if got.TimestampNS != 1735161941123456789 {
					t.Fatalf("got TimestampNS=%d, want %d", got.TimestampNS, int64(1735161941123456789))
				}
			},
		},
		{
			name:    "ShutdownNotice",
			msgType: MsgShutdownNotice,
			payload: ShutdownNotice{Reason: "server draining"},
			verify: func(t *testing.T, data []byte) {
				t.Helper()
				got, err := Decode[ShutdownNotice](data)
				if err != nil {
					t.Fatalf("Decode[ShutdownNotice] failed: %v", err)
				}
				if got.Reason != "server draining" {
					t.Fatalf("got Reason=%q, want %q", got.Reason, "server draining")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteFrame(&buf, tc.msgType, tc.payload); err != nil {
				t.Fatalf("WriteFrame failed: %v", err)
			}

			raw := buf.Bytes()
			if len(raw) < HeaderSize {
				t.Fatalf("frame too short: %d", len(raw))
			}
			if raw[0] != Version {
				t.Fatalf("header version = 0x%02x, want 0x%02x", raw[0], Version)
			}
			if raw[1] != tc.msgType {
				t.Fatalf("header msgType = 0x%02x, want 0x%02x", raw[1], tc.msgType)
			}

			gotType, gotPayload, err := ReadFrame(&buf)
			if err != nil {
				t.Fatalf("ReadFrame failed: %v", err)
			}
			if gotType != tc.msgType {
				t.Fatalf("got msgType 0x%02x, want 0x%02x", gotType, tc.msgType)
			}
			tc.verify(t, gotPayload)
		})
	}
}

func TestReadFrameRejectsInvalidHeaders(t *testing.T) {
	makeHeader := func(version, msgType byte, length uint32, body []byte) []byte {
		frame := make([]byte, HeaderSize+len(body))
		frame[0] = version
		frame[1] = msgType
		binary.BigEndian.PutUint32(frame[2:HeaderSize], length)
		copy(frame[HeaderSize:], body)
		return frame
	}

	tests := []struct {
		name    string
		frame   []byte
		wantErr error
	}{
		{
			name:    "invalid version 0x00",
			frame:   makeHeader(0x00, MsgPing, 2, []byte("{}")),
			wantErr: ErrInvalidVersion,
		},
		{
			name:    "invalid version 0x02",
			frame:   makeHeader(0x02, MsgPing, 2, []byte("{}")),
			wantErr: ErrInvalidVersion,
		},
		{
			name:    "unknown msgType 0x00",
			frame:   makeHeader(Version, 0x00, 2, []byte("{}")),
			wantErr: ErrUnknownMsgType,
		},
		{
			name:    "unknown msgType 0x99",
			frame:   makeHeader(Version, 0x99, 2, []byte("{}")),
			wantErr: ErrUnknownMsgType,
		},
		{
			name:    "oversized payload 65537",
			frame:   makeHeader(Version, MsgRegisterReq, MaxControlFrameSize+1, nil),
			wantErr: ErrFrameTooLarge,
		},
		{
			name:    "oversized payload max uint32",
			frame:   makeHeader(Version, MsgRegisterReq, 0xFFFFFFFF, nil),
			wantErr: ErrFrameTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			_, _, err := ReadFrame(bytes.NewReader(tc.frame))

			runtime.ReadMemStats(&after)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadFrame error = %v, want errors.Is(..., %v)", err, tc.wantErr)
			}

			// Verify oversize headers fail before allocating the claimed payload buffer.
			if errors.Is(tc.wantErr, ErrFrameTooLarge) {
				delta := after.TotalAlloc - before.TotalAlloc
				if delta >= uint64(MaxControlFrameSize) {
					t.Fatalf("ReadFrame allocated %d bytes on oversized frame, expected < %d", delta, MaxControlFrameSize)
				}
			}
		})
	}
}

func TestWriteFrameErrors(t *testing.T) {
	tests := []struct {
		name    string
		msgType byte
		payload any
		wantErr error
	}{
		{
			name:    "unknown msgType",
			msgType: 0x99,
			payload: Ping{TimestampNS: 1},
			wantErr: ErrUnknownMsgType,
		},
		{
			name:    "oversized payload",
			msgType: MsgShutdownNotice,
			payload: ShutdownNotice{Reason: strings.Repeat("a", int(MaxControlFrameSize))},
			wantErr: ErrFrameTooLarge,
		},
		{
			name:    "unmarshalable payload",
			msgType: MsgPing,
			payload: make(chan int),
			wantErr: ErrInvalidPayload,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := WriteFrame(&buf, tc.msgType, tc.payload)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("WriteFrame error = %v, want errors.Is(..., %v)", err, tc.wantErr)
			}
			if buf.Len() != 0 {
				t.Fatalf("expected nothing written on error, wrote %d bytes", buf.Len())
			}
		})
	}
}

func TestDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		call func(data []byte) error
	}{
		{
			name: "corrupt JSON RegisterReq",
			data: []byte(`{"mode":`),
			call: func(data []byte) error {
				_, err := Decode[RegisterReq](data)
				return err
			},
		},
		{
			name: "empty payload",
			data: []byte{},
			call: func(data []byte) error {
				_, err := Decode[Ping](data)
				return err
			},
		},
		{
			name: "wrong field type",
			data: []byte(`{"remote_port":"not-an-int"}`),
			call: func(data []byte) error {
				_, err := Decode[RegisterReq](data)
				return err
			},
		},
		{
			name: "trailing garbage",
			data: []byte(`{"timestamp_ns":1}garbage`),
			call: func(data []byte) error {
				_, err := Decode[Pong](data)
				return err
			},
		},
		{
			name: "null payload",
			data: []byte(`null`),
			call: func(data []byte) error {
				_, err := Decode[RegisterReq](data)
				return err
			},
		},
		{
			name: "padded null payload",
			data: []byte("  null \n"),
			call: func(data []byte) error {
				_, err := Decode[Ping](data)
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call(tc.data)
			if !errors.Is(err, ErrInvalidPayload) {
				t.Fatalf("Decode error = %v, want errors.Is(..., ErrInvalidPayload)", err)
			}
		})
	}
}

func TestReadFrameTruncatedEOF(t *testing.T) {
	validHeader := func(length uint32) []byte {
		h := make([]byte, HeaderSize)
		h[0] = Version
		h[1] = MsgPing
		binary.BigEndian.PutUint32(h[2:HeaderSize], length)
		return h
	}

	tests := []struct {
		name    string
		input   []byte
		wantErr error
	}{
		{
			name:    "empty reader",
			input:   nil,
			wantErr: io.EOF,
		},
		{
			name:    "truncated header 1 byte",
			input:   []byte{Version},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "truncated header 5 bytes",
			input:   []byte{Version, MsgPing, 0, 0, 0},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "header with 0 payload bytes present",
			input:   validHeader(10),
			wantErr: io.EOF,
		},
		{
			name:    "truncated payload",
			input:   append(validHeader(10), []byte(`{"tim`)...),
			wantErr: io.ErrUnexpectedEOF,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ReadFrame(bytes.NewReader(tc.input))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadFrame error = %v, want errors.Is(..., %v)", err, tc.wantErr)
			}
		})
	}
}
