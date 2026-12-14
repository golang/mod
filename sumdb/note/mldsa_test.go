// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27 && !fips140v1.0

package note

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/mod/sumdb/tlog"
)

const testCheckpoint = "go.sum database tree\n123\nf+7CoKgXKE/tNys9TTXcr/ad6U/K3xvznmzew9y6SP0=\n"

func TestGenerateMLDSA44Key(t *testing.T) {
	// Generate key pair, make sure it is all self-consistent.
	const Name = "EnochRoot"

	skey, vkey, err := generateMLDSA44Key(rand.Reader, Name)
	if err != nil {
		t.Fatalf("generateMLDSA44Key: %v", err)
	}
	signer, err := NewSigner(skey)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	verifier, err := NewVerifier(vkey)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if name := signer.Name(); name != Name {
		t.Errorf("signer.Name() = %q, want %q", name, Name)
	}
	if name := verifier.Name(); name != Name {
		t.Errorf("verifier.Name() = %q, want %q", name, Name)
	}
	shash := signer.KeyHash()
	vhash := verifier.KeyHash()
	if shash != vhash {
		t.Errorf("signer.KeyHash() = %#08x != verifier.KeyHash() = %#08x", shash, vhash)
	}

	msg := []byte(testCheckpoint)
	sig, err := signer.Sign(msg)
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}
	if !verifier.Verify(msg, sig) {
		t.Fatalf("verifier.Verify failed on signature returned by signer.Sign")
	}
	sig[0]++
	if verifier.Verify(msg, sig) {
		t.Fatalf("verifier.Verify succeeded on corrupt timestamp")
	}
	sig[0]--
	sig[len(sig)-1]++
	if verifier.Verify(msg, sig) {
		t.Fatalf("verifier.Verify succeeded on corrupt signature")
	}
	sig[len(sig)-1]--
	msg[0]++
	if verifier.Verify(msg, sig) {
		t.Fatalf("verifier.Verify succeeded on corrupt message")
	}

	// Non-checkpoint messages must be rejected.
	if _, err := signer.Sign([]byte("hi\n")); err == nil {
		t.Fatalf("signer.Sign succeeded on non-checkpoint message")
	}
	if verifier.Verify([]byte("hi\n"), sig) {
		t.Fatalf("verifier.Verify succeeded on non-checkpoint message")
	}

	// Check that generateMLDSA44Key returns an error from rand reader.
	_, _, err = generateMLDSA44Key(iotest.TimeoutReader(iotest.OneByteReader(rand.Reader)), Name)
	if err == nil {
		t.Fatalf("generateMLDSA44Key succeeded with error-returning rand reader")
	}
}

func TestFromMLDSA44(t *testing.T) {
	const Name = "EnochRoot"

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	vkey, err := newMLDSA44VerifierKey(Name, priv.PublicKey())
	if err != nil {
		t.Fatalf("newMLDSA44VerifierKey: %v", err)
	}
	verifier, err := NewVerifier(vkey)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	if verifier.Name() != Name {
		t.Errorf("verifier.Name() = %q, want %q", verifier.Name(), Name)
	}

	// Check nil key returns error.
	_, err = newMLDSA44VerifierKey(Name, nil)
	if err == nil {
		t.Errorf("newMLDSA44VerifierKey succeeded with nil key")
	}

	// Check wrong parameter returns error.
	priv65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA65): %v", err)
	}
	_, err = newMLDSA44VerifierKey(Name, priv65.PublicKey())
	if err == nil {
		t.Errorf("newMLDSA44VerifierKey succeeded with MLDSA65 key")
	}
}

func TestSignAndOpenMLDSA44(t *testing.T) {
	const Name = "MLDSA44Server"
	skey, vkey, err := generateMLDSA44Key(rand.Reader, Name)
	if err != nil {
		t.Fatalf("generateMLDSA44Key: %v", err)
	}
	signer, err := NewSigner(skey)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	verifier, err := NewVerifier(vkey)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	n := &Note{Text: testCheckpoint}
	msg, err := Sign(n, signer)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	opened, err := Open(msg, VerifierList(verifier))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if opened.Text != testCheckpoint {
		t.Errorf("opened.Text = %q, want %q", opened.Text, testCheckpoint)
	}
	if len(opened.Sigs) != 1 || opened.Sigs[0].Name != Name {
		t.Fatalf("unexpected signatures: %+v", opened.Sigs)
	}

	// Reject checkpoints with extension lines when signing or opening.
	if _, err := Sign(&Note{Text: testCheckpoint + "extension 1\n"}, signer); err == nil {
		t.Errorf("Sign succeeded on checkpoint with extension line")
	}
	withExt := bytes.Replace(msg, []byte("\n\n"), []byte("\nextension 1\n\n"), 1)
	if _, err := Open(withExt, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on checkpoint with extension line")
	}
	appendedExt := append(append([]byte(nil), msg...), []byte("extension 1\n")...)
	if _, err := Open(appendedExt, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on note with extra trailing line")
	}

	// Reject modified origin, tree size, or hash.
	modifiedOrigin := bytes.Replace(msg, []byte("go.sum database tree"), []byte("example.com/other"), 1)
	if _, err := Open(modifiedOrigin, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on modified checkpoint origin")
	}
	modifiedSize := bytes.Replace(msg, []byte("123"), []byte("124"), 1)
	if _, err := Open(modifiedSize, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on modified checkpoint size")
	}
	th2 := tlog.RecordHash([]byte("test2"))
	modifiedHash := bytes.Replace(msg, []byte("f+7CoKgXKE/tNys9TTXcr/ad6U/K3xvznmzew9y6SP0="), []byte(base64.StdEncoding.EncodeToString(th2[:])), 1)
	if _, err := Open(modifiedHash, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on modified checkpoint hash")
	}

	// Reject a signature line in non-canonical base64.
	sigLine := msg[bytes.LastIndex(msg, []byte(" "))+1 : len(msg)-1]
	nonCanonicalMsg := bytes.Replace(msg, sigLine, []byte(nonCanonical(string(sigLine))), 1)
	if _, err := Open(nonCanonicalMsg, VerifierList(verifier)); err == nil || err.Error() != "malformed note" {
		t.Errorf("Open with non-canonical signature encoding: %v, want malformed note error", err)
	}

	// Reject a verifier key in non-canonical base64.
	if _, err := NewVerifier(nonCanonical(vkey)); err == nil {
		t.Errorf("NewVerifier succeeded on non-canonical key encoding")
	}

	// Reject tampered signature.
	corrupted := append([]byte(nil), msg...)
	corrupted[len(corrupted)-10] ^= 0x01
	if _, err := Open(corrupted, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded on corrupted note signature")
	}

	// A signature from another witness/key does not verify.
	skey2, _, err := generateMLDSA44Key(rand.Reader, "witness.example/w2")
	if err != nil {
		t.Fatalf("generateMLDSA44Key: %v", err)
	}
	signer2, err := NewSigner(skey2)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	msg2, err := Sign(n, signer2)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := Open(msg2, VerifierList(verifier)); err == nil {
		t.Errorf("Open succeeded verifying another witness's signature")
	}

	// A checkpoint for an empty tree can be cosigned and verified,
	// but only with the hash of the empty string.
	empty, err := tlog.TreeHash(0, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyCheckpoint := "go.sum database tree\n0\n" + base64.StdEncoding.EncodeToString(empty[:]) + "\n"
	emptyMsg, err := Sign(&Note{Text: emptyCheckpoint}, signer)
	if err != nil {
		t.Fatalf("Sign empty tree checkpoint: %v", err)
	}
	if _, err := Open(emptyMsg, VerifierList(verifier)); err != nil {
		t.Fatalf("Open empty tree checkpoint: %v", err)
	}
	badEmptyCheckpoint := "go.sum database tree\n0\nf+7CoKgXKE/tNys9TTXcr/ad6U/K3xvznmzew9y6SP0=\n"
	if _, err := Sign(&Note{Text: badEmptyCheckpoint}, signer); err == nil {
		t.Errorf("Sign succeeded on empty-tree checkpoint with non-empty hash")
	}
}

func TestSignAndOpenHybrid(t *testing.T) {
	// 1. Generate Ed25519 key pair
	edSkey, edVkey, err := GenerateKey(rand.Reader, "Ed25519Server")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	edSigner, err := NewSigner(edSkey)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	edVerifier, err := NewVerifier(edVkey)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// 2. Generate ML-DSA-44 key pair
	mlSkey, mlVkey, err := generateMLDSA44Key(rand.Reader, "MLDSA44Server")
	if err != nil {
		t.Fatalf("generateMLDSA44Key: %v", err)
	}
	mlSigner, err := NewSigner(mlSkey)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	mlVerifier, err := NewVerifier(mlVkey)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// 3. Sign note with both Ed25519 and ML-DSA-44
	n := &Note{Text: testCheckpoint}
	msg, err := Sign(n, edSigner, mlSigner)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// 4. Open note with verifiers for both algorithms
	opened, err := Open(msg, VerifierList(edVerifier, mlVerifier))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if opened.Text != testCheckpoint {
		t.Fatalf("opened.Text = %q, want %q", opened.Text, testCheckpoint)
	}
	if len(opened.Sigs) != 2 {
		t.Fatalf("len(opened.Sigs) = %d, want 2", len(opened.Sigs))
	}
	if opened.Sigs[0].Name != "Ed25519Server" || opened.Sigs[1].Name != "MLDSA44Server" {
		t.Fatalf("unexpected signature order/names: %+v", opened.Sigs)
	}
	if len(opened.UnverifiedSigs) != 0 {
		t.Fatalf("len(opened.UnverifiedSigs) = %d, want 0", len(opened.UnverifiedSigs))
	}

	// 5. Open with only Ed25519 verifier (ML-DSA-44 is reported as unverified)
	openedEdOnly, err := Open(msg, VerifierList(edVerifier))
	if err != nil {
		t.Fatalf("Open with Ed25519 only: %v", err)
	}
	if len(openedEdOnly.Sigs) != 1 || openedEdOnly.Sigs[0].Name != "Ed25519Server" {
		t.Fatalf("unexpected verified signatures: %+v", openedEdOnly.Sigs)
	}
	if len(openedEdOnly.UnverifiedSigs) != 1 || openedEdOnly.UnverifiedSigs[0].Name != "MLDSA44Server" {
		t.Fatalf("unexpected unverified signatures: %+v", openedEdOnly.UnverifiedSigs)
	}

	// 6. Open with only ML-DSA-44 verifier (Ed25519 is reported as unverified)
	openedMlOnly, err := Open(msg, VerifierList(mlVerifier))
	if err != nil {
		t.Fatalf("Open with ML-DSA-44 only: %v", err)
	}
	if len(openedMlOnly.Sigs) != 1 || openedMlOnly.Sigs[0].Name != "MLDSA44Server" {
		t.Fatalf("unexpected verified signatures: %+v", openedMlOnly.Sigs)
	}
	if len(openedMlOnly.UnverifiedSigs) != 1 || openedMlOnly.UnverifiedSigs[0].Name != "Ed25519Server" {
		t.Fatalf("unexpected unverified signatures: %+v", openedMlOnly.UnverifiedSigs)
	}
}

// nonCanonical returns a non-canonical base64 encoding of the same bytes
// as s, which must be canonical and padded, by setting the lowest of the
// padding bits in its last data character.
func nonCanonical(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	if !strings.HasSuffix(s, "=") {
		panic("nonCanonical: no padding in " + s)
	}
	i := len(strings.TrimRight(s, "=")) - 1
	return s[:i] + string(alphabet[strings.IndexByte(alphabet, s[i])+1]) + s[i+1:]
}
