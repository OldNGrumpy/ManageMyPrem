// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package db

import (
	"context"
	"database/sql"
	"errors"

	"mmp/common/canon"
	"mmp/common/envelope"
	"mmp/common/payload"
)

// Querier is *sql.DB or *sql.Tx.
type Querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

// Latest returns the newest stored trust object of a type (POLICY, BASELINE, CATALOG): its version and envelope.
func Latest(ctx context.Context, q Querier, typ string) (int64, []byte, error) {
	var v int64
	var env []byte
	err := q.QueryRowContext(ctx, "SELECT version, envelope FROM trust_objects WHERE type = ? ORDER BY version DESC LIMIT 1", typ).Scan(&v, &env)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return v, env, err
}

// payloadOf decodes a stored envelope's payload (already verified at import) into out.
func payloadOf(env []byte, out any) error {
	var e envelope.Envelope
	if err := canon.Decode(env, &e); err != nil {
		return err
	}
	p, err := envelope.B64.DecodeString(e.Payload)
	if err != nil {
		return err
	}
	return canon.Decode(p, out)
}

// PayloadOf decodes the payload of a stored, verified envelope.
func PayloadOf(env []byte, out any) error { return payloadOf(env, out) }

// CurrentPolicy returns the newest imported POLICY, or nil.
func CurrentPolicy(ctx context.Context, q Querier) (*payload.Policy, error) {
	v, env, err := Latest(ctx, q, "POLICY")
	if err != nil || v == 0 {
		return nil, err
	}
	var p payload.Policy
	return &p, payloadOf(env, &p)
}

// CurrentBaseline returns the newest imported BASELINE, or nil.
func CurrentBaseline(ctx context.Context, q Querier) (*payload.Baseline, error) {
	v, env, err := Latest(ctx, q, "BASELINE")
	if err != nil || v == 0 {
		return nil, err
	}
	var b payload.Baseline
	return &b, payloadOf(env, &b)
}

// Device is a devices row (the columns slice 1 reads).
type Device struct {
	ID, State, ExecutorKeyID, ExecutorAlg, ExecutorPub, OSFamily string
	Classes                                                      []string
	RecordVersion, SeqStatus                                     int64
	BootID                                                       sql.NullString
}

// GetDevice reads one device.
func GetDevice(ctx context.Context, q Querier, id string) (*Device, error) {
	var d Device
	var classes sql.NullString
	err := q.QueryRowContext(ctx, `SELECT device_id, state, executor_key_id, executor_alg, executor_pub, os_family, classes,
		record_version, seq_status, boot_id FROM devices WHERE device_id = ?`, id).Scan(&d.ID, &d.State, &d.ExecutorKeyID,
		&d.ExecutorAlg, &d.ExecutorPub, &d.OSFamily, &classes, &d.RecordVersion, &d.SeqStatus, &d.BootID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if classes.Valid {
		if err := canon.Decode([]byte(classes.String), &d.Classes); err != nil {
			return nil, err
		}
	}
	return &d, nil
}
