// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package splittunnel

import "tailscale.com/types/logger"

// New always returns ErrNotSupported on non-Linux platforms. Application-based
// split tunneling is currently implemented only for Linux.
func New(logf logger.Logf) (Manager, error) {
	return nil, ErrNotSupported
}
