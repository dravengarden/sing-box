// Package recoveryipc implements one bounded request per local connection.
// The client half-closes after the operation byte and optional import bytes.
// The reply is a file count followed by length-prefixed names and contents.
// Zero files acknowledges import, and a closed connection signals failure.
package recoveryipc

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tailscale/peercred"
)

const (
	Import    byte = 1
	Snapshot  byte = 2
	Export    byte = 3
	MaxBytes       = 8 << 20
	maxUpdate      = 16 << 10
	maxFiles       = 34
	timeout        = 30 * time.Second
)

type Operator interface {
	ImportRecovery([]byte) error
	MirrorSnapshot() (map[string][]byte, error)
	ExportRuntime() ([]byte, error)
}

var errInvalid = errors.New("invalid or oversized recovery message")

func sameUser(conn net.Conn) bool {
	cred, err := peercred.Get(conn)
	if err != nil {
		return false
	}
	uid, ok := cred.UserID()
	return ok && uid == strconv.Itoa(os.Geteuid())
}

func ReadInput(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > MaxBytes {
		return nil, errInvalid
	}
	return b, nil
}

func valid(name string, size int, op byte) bool {
	if size <= 0 || size > MaxBytes {
		return false
	}
	if op == Export {
		return name == "runtime.json" && size <= maxUpdate
	}
	return op == Snapshot && len(name) <= 255 && filepath.Base(name) == name && !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json")
}

func Serve(conn net.Conn, c Operator) error {
	if !sameUser(conn) {
		return errors.New("recovery peer rejected")
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	var op byte
	if err := binary.Read(conn, binary.BigEndian, &op); err != nil {
		return err
	}
	var files map[string][]byte
	switch op {
	case Import:
		b, err := ReadInput(conn)
		if err != nil {
			return err
		}
		// ImportRecovery also enforces the 16 KiB runtime_update limit.
		if err = c.ImportRecovery(b); err != nil {
			return err
		}
	case Snapshot:
		var err error
		files, err = c.MirrorSnapshot()
		if err != nil {
			return err
		}
		if len(files) == 0 || len(files) > maxFiles {
			return errInvalid
		}
	case Export:
		data, err := c.ExportRuntime()
		if err != nil {
			return err
		}
		files = map[string][]byte{"runtime.json": data}
	default:
		return errInvalid
	}
	if _, err := conn.Write([]byte{byte(len(files))}); err != nil {
		return err
	}
	for name, data := range files {
		if !valid(name, len(data), op) {
			return errInvalid
		}
		if _, err := conn.Write(append([]byte{byte(len(name))}, name...)); err != nil {
			return err
		}
		if err := binary.Write(conn, binary.BigEndian, uint32(len(data))); err != nil {
			return err
		}
		if _, err := conn.Write(data); err != nil {
			return err
		}
	}
	return nil
}

func Request(socket string, op byte, input []byte) (map[string][]byte, error) {
	if len(input) > MaxBytes {
		return nil, errInvalid
	}
	conn, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if !sameUser(conn) {
		return nil, errors.New("recovery socket owner mismatch")
	}
	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err = conn.Write([]byte{op}); err != nil {
		return nil, err
	}
	if len(input) > 0 {
		if _, err = conn.Write(input); err != nil {
			return nil, err
		}
	}
	if err = conn.(*net.UnixConn).CloseWrite(); err != nil {
		return nil, err
	}
	var count byte
	if err = binary.Read(conn, binary.BigEndian, &count); err != nil {
		return nil, errors.New("recovery request failed")
	}
	if count > maxFiles || (count == 0) != (op == Import) || op == Export && count != 1 {
		return nil, errInvalid
	}
	files := make(map[string][]byte, count)
	for range count {
		var n byte
		if err = binary.Read(conn, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		name := make([]byte, n)
		if _, err = io.ReadFull(conn, name); err != nil {
			return nil, err
		}
		var size uint32
		if err = binary.Read(conn, binary.BigEndian, &size); err != nil {
			return nil, err
		}
		if !valid(string(name), int(size), op) || files[string(name)] != nil {
			return nil, errInvalid
		}
		data := make([]byte, size)
		if _, err = io.ReadFull(conn, data); err != nil {
			return nil, err
		}
		files[string(name)] = data
	}
	return files, nil
}
