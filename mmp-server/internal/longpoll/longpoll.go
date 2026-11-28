// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package longpoll wakes waiting GET /v1/work requests (LLD Server 5.4): every API node tails change_log every
// 500 ms and wakes its local waiters, global changes all of them, device changes that device's. The change log is a
// hint only: a woken waiter recomputes from the database.
package longpoll

import (
	"context"
	"database/sql"
	"log"
	"sync"
	"time"
)

// Hub holds this node's waiters.
type Hub struct {
	mu      sync.Mutex
	waiters map[string]map[chan struct{}]struct{} // device ID → waiters
}

func NewHub() *Hub { return &Hub{waiters: map[string]map[chan struct{}]struct{}{}} }

// Wait registers a waiter for a device; call the returned cancel when done.
func (h *Hub) Wait(deviceID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.waiters[deviceID] == nil {
		h.waiters[deviceID] = map[chan struct{}]struct{}{}
	}
	h.waiters[deviceID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.waiters[deviceID], ch)
		if len(h.waiters[deviceID]) == 0 {
			delete(h.waiters, deviceID)
		}
		h.mu.Unlock()
	}
}

// Wake wakes a device's waiters, or every waiter for deviceID "".
func (h *Hub) Wake(deviceID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for dev, ws := range h.waiters {
		if deviceID != "" && dev != deviceID {
			continue
		}
		for ch := range ws {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}

// Tail follows change_log from its current end until ctx ends, and purges rows older than an hour.
func (h *Hub) Tail(ctx context.Context, d *sql.DB, logger *log.Logger) {
	var last int64
	if err := d.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq), 0) FROM change_log").Scan(&last); err != nil && logger != nil {
		logger.Printf("longpoll: %v", err)
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	purge := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		rows, err := d.QueryContext(ctx, "SELECT seq, scope, COALESCE(device_id, '') FROM change_log WHERE seq > ? ORDER BY seq LIMIT 1000", last)
		if err != nil {
			if logger != nil && ctx.Err() == nil {
				logger.Printf("longpoll: %v", err)
			}
			continue
		}
		for rows.Next() {
			var seq int64
			var scope, dev string
			if rows.Scan(&seq, &scope, &dev) == nil {
				last = seq
				if scope == "global" {
					h.Wake("")
				} else {
					h.Wake(dev)
				}
			}
		}
		rows.Close()
		if time.Since(purge) > 10*time.Minute {
			d.ExecContext(ctx, "DELETE FROM change_log WHERE created_at < NOW(6) - INTERVAL 1 HOUR LIMIT 10000")
			purge = time.Now()
		}
	}
}
