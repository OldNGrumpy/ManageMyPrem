// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

//go:build !windows

package cngkey

import "crypto"

// Open is Windows only.
func Open(r *Ref) (crypto.Signer, error) { return nil, ErrUnsupported }

// Create is Windows only.
func Create(name, agentSID string) (*Ref, error) { return nil, ErrUnsupported }

// Delete is Windows only.
func Delete(r *Ref) error { return ErrUnsupported }
