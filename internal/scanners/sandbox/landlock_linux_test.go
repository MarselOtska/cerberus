//go:build linux && !race

// The probes run this test binary as the scanner, under the 4 GiB address space
// limit. A race-enabled binary needs far more to start, so CI runs these without
// the race detector, in a step of their own.

package sandbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// probeRun runs the test binary as the scanner and returns the probe's exit code.
func probeRun(t *testing.T, sp Spec, op string, args ...string) int {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	sp.Path = self
	sp.Args = append([]string{probeMarker, op}, args...)

	got, err := box(t).Run(context.Background(), sp)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	return got.ExitCode
}

func needABI(t *testing.T, want int) {
	t.Helper()

	if abi := box(t).Isolation().ABI; abi < want {
		t.Skipf("this kernel has Landlock ABI %d and the check needs ABI %d", abi, want)
	}
}

func TestLandlockDeniesTCPConnect(t *testing.T) {
	t.Parallel()
	needABI(t, networkABI)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	if got := probeRun(t, spec(t), "connect", listener.Addr().String()); got != probeDenied {
		t.Errorf("connect exit = %d, want %d", got, probeDenied)
	}
}

func TestLandlockFilesystem(t *testing.T) {
	t.Parallel()
	needABI(t, 1)

	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")

	if err := os.WriteFile(secret, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	beside, err := os.CreateTemp(filepath.Dir(self), "beside-the-scanner")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.Remove(beside.Name()) })

	if err := beside.Close(); err != nil {
		t.Fatal(err)
	}

	sp := spec(t)
	allowed := filepath.Join(sp.Dir, "input.yml")

	if err := os.WriteFile(allowed, []byte("on: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	database := t.TempDir()
	record := filepath.Join(database, "all.zip")

	if err := os.WriteFile(record, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}

	sp.ReadOnly = []string{database}

	tests := []struct {
		name string
		op   string
		args []string
		list bool
		want int
	}{
		{name: "write outside scratch", op: "write", args: []string{filepath.Join(outside, "out")}, want: probeDenied},
		{name: "write to the input", op: "write", args: []string{filepath.Join(sp.Dir, "out")}, want: probeDenied},
		{name: "write inside scratch", op: "write-scratch", args: nil, want: probeAllowed},
		{name: "read outside the allowed set", op: "read", args: []string{secret}, want: probeDenied},
		{name: "read the input", op: "read", args: []string{allowed}, want: probeAllowed},
		{name: "read beside the scanner binary", op: "read", args: []string{beside.Name()}, want: probeDenied},
		{name: "read the scanner binary", op: "read", args: []string{self}, want: probeAllowed},
		{name: "read a read-only path", op: "read", args: []string{record}, want: probeAllowed},
		{name: "write to a read-only path", op: "write", args: []string{filepath.Join(database, "out")}, want: probeDenied},
		{name: "list outside the allowed set", op: "list", args: []string{outside}, want: probeDenied},
		{name: "list the root", op: "list", args: []string{"/"}, list: true, want: probeAllowed},
		{name: "list outside with ListDirs", op: "list", args: []string{outside}, list: true, want: probeAllowed},
		{name: "read outside with ListDirs", op: "read", args: []string{secret}, list: true, want: probeDenied},
		{name: "write outside with ListDirs", op: "write", args: []string{filepath.Join(outside, "out")}, list: true, want: probeDenied},
		{name: "write to the input with ListDirs", op: "write", args: []string{filepath.Join(sp.Dir, "out")}, list: true, want: probeDenied},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := sp
			s.ListDirs = tc.list

			if got := probeRun(t, s, tc.op, tc.args...); got != tc.want {
				t.Errorf("%s exit = %d, want %d", tc.op, got, tc.want)
			}
		})
	}
}
