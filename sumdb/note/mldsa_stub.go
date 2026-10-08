//go:build !go1.27

// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package note

func mldsa44Verify(name string, key []byte) (func(msg, sig []byte) bool, error) {
	return nil, errVerifierAlg
}

func mldsa44Sign(name string, key []byte) ([]byte, func(msg []byte) ([]byte, error), error) {
	return nil, nil, errSignerAlg
}
