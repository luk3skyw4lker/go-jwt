package utils

import (
	"errors"
	"os"
	"testing"
)

// TestSplitTokenDoesNotPanic is the regression test for a panic on input the
// caller does not control: SplitToken used to panic on anything with fewer
// than three segments, and every caller is holding a string that arrived from
// a client.
func TestSplitToken(t *testing.T) {
	for _, tc := range []struct {
		name  string
		token string
		valid bool
	}{
		{"three segments", "aaa.bbb.ccc", true},
		{"empty", "", false},
		{"no separator", "notatoken", false},
		{"two segments", "aaa.bbb", false},
		{"four segments", "aaa.bbb.ccc.ddd", false},
		{"blank header", ".bbb.ccc", false},
		{"blank payload", "aaa..ccc", false},
		{"blank signature", "aaa.bbb.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("SplitToken panicked on %q: %v", tc.token, r)
				}
			}()

			header, payload, signature, err := SplitToken(tc.token)
			if !tc.valid {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("error = %v, want ErrInvalidToken", err)
				}
				return
			}

			if err != nil {
				t.Fatalf("SplitToken: %v", err)
			}
			if header != "aaa" || payload != "bbb" || signature != "ccc" {
				t.Fatalf("got %q, %q, %q", header, payload, signature)
			}
		})
	}
}

// TestGenerateRSAKeyPairFileModes: the private key was written 0700 and the
// public key 0755 — executable, and the private key's mode was only right by
// accident of having no group or other bits. Neither file is a program.
func TestGenerateRSAKeyPairFileModes(t *testing.T) {
	// os.Chdir rather than t.Chdir, which needs Go 1.24; go.mod says 1.22.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	GenerateRSAKeyPair(true)

	private, err := os.Stat("key.rsa")
	if err != nil {
		t.Fatalf("stat key.rsa: %v", err)
	}
	if perm := private.Mode().Perm(); perm != 0600 {
		t.Fatalf("key.rsa mode = %#o, want 0600", perm)
	}

	public, err := os.Stat("key.rsa.pub")
	if err != nil {
		t.Fatalf("stat key.rsa.pub: %v", err)
	}
	// Compare under the umask's reach only: 0644 may legitimately come out
	// narrower, but must never be executable or writable by others.
	if perm := public.Mode().Perm(); perm&0133 != 0 || perm&0600 != 0600 {
		t.Fatalf("key.rsa.pub mode = %#o, want 0644", perm)
	}
}
