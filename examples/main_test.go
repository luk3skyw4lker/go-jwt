package main

import "testing"

// TestExampleRoundTrip keeps the example runnable: it once panicked at
// start-up because the private key was passed where the public key belonged.
func TestExampleRoundTrip(t *testing.T) {
	token := generate()
	if token == "" {
		t.Fatal("generate returned an empty token")
	}
	if !verify(token) {
		t.Fatal("the example's own token did not verify")
	}
}
