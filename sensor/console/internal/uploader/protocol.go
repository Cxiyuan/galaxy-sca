package uploader

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Wire framing constants for the Zeek -> body-uploader UDS protocol.
//
// The header is always 32 bytes. The variable-length body_id follows the
// header, then the payload:
//
//	offset  size  field
//	0       4     magic "GSCB"
//	4       1     version (1)
//	5       1     type
//	6       2     flags
//	8       2     header_len (32 + body_id_len)
//	10      4     payload_len
//	14      8     seq (per connection, starts at 1)
//	22      2     body_id_len (0..128)
//	24      2     reserved (must be 0)
//	26      6     reserved2 (must be 0)
//	32      N     body_id
//
// All integers are big-endian. Fields are serialized by offset; never cast a
// Go struct onto the wire representation.
const (
	FrameMagic      = "GSCB"
	FrameVersion    = 1
	FrameHeaderSize = 32
	MaxBodyIDLen    = 128
	MaxPayloadLen   = 1 << 20
	MaxFrameSize    = FrameHeaderSize + MaxBodyIDLen + MaxPayloadLen
)

// FrameType identifies the payload carried by a frame.
type FrameType uint8

const (
	FrameHello     FrameType = 1
	FrameBodyStart FrameType = 2
	FrameChunk     FrameType = 3
	FrameBodyEnd   FrameType = 4
	FrameAbort     FrameType = 5
	FrameAck       FrameType = 6
	FrameHeartbeat FrameType = 7
)

func (t FrameType) String() string {
	switch t {
	case FrameHello:
		return "HELLO"
	case FrameBodyStart:
		return "BODY_START"
	case FrameChunk:
		return "CHUNK"
	case FrameBodyEnd:
		return "BODY_END"
	case FrameAbort:
		return "ABORT"
	case FrameAck:
		return "ACK"
	case FrameHeartbeat:
		return "HEARTBEAT"
	default:
		return fmt.Sprintf("TYPE(%d)", uint8(t))
	}
}

var (
	ErrShortFrame    = errors.New("uploader: short frame")
	ErrBadMagic      = errors.New("uploader: bad frame magic")
	ErrBadVersion    = errors.New("uploader: unsupported frame version")
	ErrBadHeader     = errors.New("uploader: invalid frame header")
	ErrFrameTooLarge = errors.New("uploader: frame too large")
	ErrShortWrite    = errors.New("uploader: short write")
)

// FrameHeader is the fixed 32-byte header.
type FrameHeader struct {
	Version    uint8
	Type       FrameType
	Flags      uint16
	HeaderLen  uint16
	PayloadLen uint32
	Seq        uint64
	BodyIDLen  uint16
	Reserved   uint16
	Reserved2  [6]byte
}

// MarshalBinary encodes the header. HeaderLen, PayloadLen and BodyIDLen are
// authoritative fields on the wire; callers normally let WriteFrame fill them.
func (h FrameHeader) MarshalBinary() ([]byte, error) {
	if h.Version == 0 {
		h.Version = FrameVersion
	}
	if h.Version != FrameVersion {
		return nil, fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	if h.Reserved != 0 || h.Reserved2 != [6]byte{} {
		return nil, fmt.Errorf("%w: reserved fields must be zero", ErrBadHeader)
	}
	if h.BodyIDLen > MaxBodyIDLen {
		return nil, fmt.Errorf("%w: body_id_len %d", ErrBadHeader, h.BodyIDLen)
	}
	wantHeaderLen := uint16(FrameHeaderSize) + h.BodyIDLen
	if h.HeaderLen != wantHeaderLen {
		return nil, fmt.Errorf("%w: header_len %d, want %d", ErrBadHeader, h.HeaderLen, wantHeaderLen)
	}
	if h.PayloadLen > MaxPayloadLen {
		return nil, fmt.Errorf("%w: payload_len %d", ErrFrameTooLarge, h.PayloadLen)
	}

	b := make([]byte, FrameHeaderSize)
	copy(b[0:4], FrameMagic)
	b[4] = h.Version
	b[5] = byte(h.Type)
	binary.BigEndian.PutUint16(b[6:8], h.Flags)
	binary.BigEndian.PutUint16(b[8:10], h.HeaderLen)
	binary.BigEndian.PutUint32(b[10:14], h.PayloadLen)
	binary.BigEndian.PutUint64(b[14:22], h.Seq)
	binary.BigEndian.PutUint16(b[22:24], h.BodyIDLen)
	binary.BigEndian.PutUint16(b[24:26], h.Reserved)
	copy(b[26:32], h.Reserved2[:])
	return b, nil
}

// ParseFrameHeader validates and decodes a 32-byte header.
func ParseFrameHeader(b []byte) (FrameHeader, error) {
	if len(b) < FrameHeaderSize {
		return FrameHeader{}, ErrShortFrame
	}
	if string(b[0:4]) != FrameMagic {
		return FrameHeader{}, ErrBadMagic
	}
	h := FrameHeader{
		Version:    b[4],
		Type:       FrameType(b[5]),
		Flags:      binary.BigEndian.Uint16(b[6:8]),
		HeaderLen:  binary.BigEndian.Uint16(b[8:10]),
		PayloadLen: binary.BigEndian.Uint32(b[10:14]),
		Seq:        binary.BigEndian.Uint64(b[14:22]),
		BodyIDLen:  binary.BigEndian.Uint16(b[22:24]),
		Reserved:   binary.BigEndian.Uint16(b[24:26]),
	}
	copy(h.Reserved2[:], b[26:32])

	if h.Version != FrameVersion {
		return FrameHeader{}, fmt.Errorf("%w: %d", ErrBadVersion, h.Version)
	}
	if h.Reserved != 0 || h.Reserved2 != [6]byte{} {
		return FrameHeader{}, fmt.Errorf("%w: reserved fields must be zero", ErrBadHeader)
	}
	if h.BodyIDLen > MaxBodyIDLen {
		return FrameHeader{}, fmt.Errorf("%w: body_id_len %d", ErrBadHeader, h.BodyIDLen)
	}
	wantHeaderLen := uint16(FrameHeaderSize) + h.BodyIDLen
	if h.HeaderLen != wantHeaderLen {
		return FrameHeader{}, fmt.Errorf("%w: header_len %d, want %d", ErrBadHeader, h.HeaderLen, wantHeaderLen)
	}
	if h.PayloadLen > MaxPayloadLen {
		return FrameHeader{}, fmt.Errorf("%w: payload_len %d", ErrFrameTooLarge, h.PayloadLen)
	}
	return h, nil
}

// Frame is one decoded wire frame.
type Frame struct {
	Header  FrameHeader
	BodyID  string
	Payload []byte
}

// NewFrame builds a frame with the lengths filled in. WriteFrame updates the
// lengths again, so callers may use this only for tests or in-memory queues.
func NewFrame(t FrameType, seq uint64, bodyID string, payload []byte) (Frame, error) {
	if len(bodyID) > MaxBodyIDLen {
		return Frame{}, fmt.Errorf("%w: body_id_len %d", ErrBadHeader, len(bodyID))
	}
	if len(payload) > MaxPayloadLen {
		return Frame{}, fmt.Errorf("%w: payload_len %d", ErrFrameTooLarge, len(payload))
	}
	return Frame{
		Header: FrameHeader{
			Version:    FrameVersion,
			Type:       t,
			HeaderLen:  uint16(FrameHeaderSize + len(bodyID)),
			PayloadLen: uint32(len(payload)),
			Seq:        seq,
			BodyIDLen:  uint16(len(bodyID)),
		},
		BodyID:  bodyID,
		Payload: payload,
	}, nil
}

// ReadFrame reads exactly one frame. It bounds every allocation using the
// header limits; a peer cannot make the uploader allocate an unbounded buffer.
func ReadFrame(r io.Reader) (Frame, error) {
	var hb [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hb[:]); err != nil {
		return Frame{}, err
	}
	h, err := ParseFrameHeader(hb[:])
	if err != nil {
		return Frame{}, err
	}

	bodyID := make([]byte, int(h.BodyIDLen))
	if _, err := io.ReadFull(r, bodyID); err != nil {
		return Frame{}, err
	}
	payload := make([]byte, int(h.PayloadLen))
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, err
	}
	return Frame{Header: h, BodyID: string(bodyID), Payload: payload}, nil
}

// WriteFrame writes one complete frame. It rejects a body_id or payload that
// disagrees with the header limits rather than emitting an ambiguous frame.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.BodyID) > MaxBodyIDLen {
		return fmt.Errorf("%w: body_id_len %d", ErrBadHeader, len(f.BodyID))
	}
	if len(f.Payload) > MaxPayloadLen {
		return fmt.Errorf("%w: payload_len %d", ErrFrameTooLarge, len(f.Payload))
	}

	f.Header.Version = FrameVersion
	f.Header.HeaderLen = uint16(FrameHeaderSize + len(f.BodyID))
	f.Header.PayloadLen = uint32(len(f.Payload))
	f.Header.BodyIDLen = uint16(len(f.BodyID))

	hb, err := f.Header.MarshalBinary()
	if err != nil {
		return err
	}
	if err := writeAll(w, hb); err != nil {
		return err
	}
	if err := writeAll(w, []byte(f.BodyID)); err != nil {
		return err
	}
	return writeAll(w, f.Payload)
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// EncodeChunk builds the CHUNK payload: offset u64, data_len u32, data.
func EncodeChunk(offset uint64, data []byte) ([]byte, error) {
	if len(data) > MaxPayloadLen-12 {
		return nil, fmt.Errorf("%w: chunk %d bytes", ErrFrameTooLarge, len(data))
	}
	b := make([]byte, 12+len(data))
	binary.BigEndian.PutUint64(b[0:8], offset)
	binary.BigEndian.PutUint32(b[8:12], uint32(len(data)))
	copy(b[12:], data)
	return b, nil
}

// DecodeChunk validates and splits a CHUNK payload.
func DecodeChunk(p []byte) (offset uint64, data []byte, err error) {
	if len(p) < 12 {
		return 0, nil, fmt.Errorf("%w: chunk payload %d bytes", ErrBadHeader, len(p))
	}
	offset = binary.BigEndian.Uint64(p[0:8])
	n := binary.BigEndian.Uint32(p[8:12])
	if int(n) != len(p)-12 {
		return 0, nil, fmt.Errorf("%w: chunk data_len %d, payload %d", ErrBadHeader, n, len(p)-12)
	}
	return offset, p[12:], nil
}
