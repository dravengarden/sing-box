// Package elephantbond implements transparent L4 lazy multi-connection chunk
// bonding between a Stormbird sing-box client and a Stormbird sing-box exit
// (e.g. OVH). Small flows stay on 1 standard connection (zero overhead, zero
// extra sockets). Sustained large downloads automatically and heuristically
// scale up to K=2..6 staggered worker sub-tunnels with credit-based dynamic
// work-stealing, per-chunk stall recovery, tail speculative hedging, bounded
// sliding-window backpressure, and Clio telemetry.
package elephantbond

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	KiB = 1024
	MiB = 1024 * 1024

	protoVersion byte = 1

	RolePrimary byte = 1
	RoleWorker  byte = 2

	FrameData   byte = 1 // [8B chunkID][1B flags][payload] (server -> client)
	FrameAck    byte = 2 // [8B chunkID] (client -> server)
	FrameCredit byte = 3 // [2B credits] (client worker -> server: pull next chunk)
	FrameUpload byte = 4 // [1B flags][payload] (client primary -> server)
	FrameClose  byte = 5 // [4B errLen][errMsg] (either direction)

	FlagEOF byte = 0x01

	maxFramePayload = 2*MiB + 64*KiB

	DefaultUpgradeBytes   = 1536 * KiB // 1.5 MiB before spawning worker #2
	DefaultMaxWorkers     = 6
	DefaultMaxWindowBytes = 16 * MiB
	DefaultTargetMBps     = 10.0 // stop adding workers once already >= 10 MB/s
	DefaultChunkTimeout   = 8 * time.Second
)

var protoMagic = [4]byte{'S', 'B', '0', '1'}

type SessionID [16]byte

type Handshake struct {
	Role      byte
	SessionID SessionID
	Dest      string // Only populated on RolePrimary
}

func WriteHandshake(w io.Writer, h Handshake) error {
	destBytes := []byte(h.Dest)
	if len(destBytes) > 4096 {
		return errors.New("elephantbond destination too long")
	}
	buf := make([]byte, 4+1+1+16+2+len(destBytes))
	copy(buf[0:4], protoMagic[:])
	buf[4] = protoVersion
	buf[5] = h.Role
	copy(buf[6:22], h.SessionID[:])
	binary.BigEndian.PutUint16(buf[22:24], uint16(len(destBytes)))
	copy(buf[24:], destBytes)
	_, err := w.Write(buf)
	return err
}

func ReadHandshake(r io.Reader) (Handshake, error) {
	var hdr [24]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Handshake{}, err
	}
	if hdr[0] != protoMagic[0] || hdr[1] != protoMagic[1] || hdr[2] != protoMagic[2] || hdr[3] != protoMagic[3] {
		return Handshake{}, errors.New("invalid elephantbond magic")
	}
	if hdr[4] != protoVersion {
		return Handshake{}, fmt.Errorf("unsupported elephantbond version %d", hdr[4])
	}
	role := hdr[5]
	if role != RolePrimary && role != RoleWorker {
		return Handshake{}, fmt.Errorf("invalid elephantbond role %d", role)
	}
	var h Handshake
	h.Role = role
	copy(h.SessionID[:], hdr[6:22])
	destLen := int(binary.BigEndian.Uint16(hdr[22:24]))
	if destLen > 4096 {
		return Handshake{}, errors.New("elephantbond dest too long")
	}
	if destLen > 0 {
		dest := make([]byte, destLen)
		if _, err := io.ReadFull(r, dest); err != nil {
			return Handshake{}, err
		}
		h.Dest = string(dest)
	}
	return h, nil
}

func writeFrame(w io.Writer, ftype byte, body []byte) error {
	if len(body) > maxFramePayload {
		return fmt.Errorf("elephantbond frame too large: %d", len(body))
	}
	var hdr [5]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[1:5]))
	if length > maxFramePayload {
		return 0, nil, fmt.Errorf("elephantbond incoming frame too large: %d", length)
	}
	var body []byte
	if length > 0 {
		body = make([]byte, length)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], body, nil
}

func writeDataFrame(w io.Writer, chunkID uint64, flags byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = FrameData
	binary.BigEndian.PutUint32(hdr[1:5], uint32(9+len(payload)))
	binary.BigEndian.PutUint64(hdr[5:13], chunkID)
	hdr[13] = flags
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func writeAckFrame(w io.Writer, chunkID uint64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], chunkID)
	return writeFrame(w, FrameAck, b[:])
}

func writeCreditFrame(w io.Writer, credits uint16) error {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], credits)
	return writeFrame(w, FrameCredit, b[:])
}

func writeUploadFrame(w io.Writer, flags byte, payload []byte) error {
	var hdr [6]byte
	hdr[0] = FrameUpload
	binary.BigEndian.PutUint32(hdr[1:5], uint32(1+len(payload)))
	hdr[5] = flags
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

// TargetWorkersForFlow implements the adaptive size-and-velocity heuristic for
// opaque L4 streams whose total length is unknown ahead of time.
func TargetWorkersForFlow(bytesDown int64, recentMBps float64, cfg HeuristicConfig) int {
	maxW := cfg.MaxWorkers
	if maxW <= 0 {
		maxW = DefaultMaxWorkers
	}
	if maxW > 8 {
		maxW = 8
	}
	upgrade := cfg.UpgradeBytes
	if upgrade <= 0 {
		upgrade = DefaultUpgradeBytes
	}
	targetMBps := cfg.TargetMBps
	if targetMBps <= 0 {
		targetMBps = DefaultTargetMBps
	}
	if bytesDown < upgrade {
		return 1
	}
	// If single/current connections already saturate target throughput (e.g. fast LAN/direct),
	// keep concurrency lean instead of opening extra sockets.
	if recentMBps >= targetMBps {
		return min(2, maxW)
	}
	var desired int
	switch {
	case bytesDown < 4*MiB:
		desired = 2
	case bytesDown < 10*MiB:
		desired = 4
	default:
		desired = 6
	}
	return min(desired, maxW)
}

// ChunkSizeForFlow adaptively steps chunk size up as a flow proves itself to be
// a large transfer: 64 KiB during initial interactive phase (zero TTFB delay!),
// 512 KiB once upgraded, and 1 MiB past 8 MiB for peak BDP efficiency.
func ChunkSizeForFlow(bytesSent int64, upgradeBytes int64) int {
	if upgradeBytes <= 0 {
		upgradeBytes = DefaultUpgradeBytes
	}
	switch {
	case bytesSent < upgradeBytes:
		return 64 * KiB
	case bytesSent < 8*MiB:
		return 512 * KiB
	default:
		return 1 * MiB
	}
}

type HeuristicConfig struct {
	UpgradeBytes   int64
	MaxWorkers     int
	TargetMBps     float64
	DisableStagger bool
}
