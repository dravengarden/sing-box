package recoveryipc

import (
	"bytes"
	"net"
	"testing"
)

func TestLimitsAndCredentials(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if sameUser(a) {
		t.Fatal("accepted connection without credentials")
	}
	for _, size := range []int{0, MaxBytes, MaxBytes + 1} {
		_, err := ReadInput(bytes.NewReader(make([]byte, size)))
		if (err == nil) != (size == MaxBytes) {
			t.Fatalf("input %d: %v", size, err)
		}
	}
	if valid("../file.json", 1, Snapshot) || valid("file.json", MaxBytes+1, Snapshot) || valid("runtime.json", maxUpdate+1, Export) || !valid("runtime.json", maxUpdate, Export) {
		t.Fatal("file validation")
	}
}
