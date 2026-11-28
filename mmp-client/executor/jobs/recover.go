// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package jobs

import (
	"context"
	"database/sql"

	"mmp/client/executor/store"
	"mmp/common/payload"
)

// Recover handles journal rows left in started at executor start (5.5): a system.reboot after its restart is
// finished (or still waited for), a run that is still going is reattached (H1), one that ended while the executor
// was down is read and reported normally, anything else is interrupted and never re-run (HLD 3.10). Reattached runs
// finish in the background.
func (e *Engine) Recover(ctx context.Context) error {
	e.init()
	rows, err := e.Store.DB.QueryContext(ctx, "SELECT job_id, run_id, task_digest FROM jobs WHERE state = 'started'")
	if err != nil {
		return err
	}
	type started struct{ job, runID, task string }
	var list []started
	for rows.Next() {
		var s started
		rows.Scan(&s.job, &s.runID, &s.task)
		list = append(list, s)
	}
	rows.Close()
	for _, s := range list {
		var task payload.Task
		if e, ok := store.TaskEntry(e.Store.DB, s.task); ok {
			store.PayloadOf(e.Envelope, &task)
		}
		if task.Kind == "builtin" && task.Action == "system.reboot" && e.recoverReboot(ctx, s.job, &task) {
			continue
		}
		if task.Kind == "builtin" && task.Action == "client.update" && e.recoverPending(ctx, s.job, &task) {
			continue
		}
		running, ended := e.Runner.Recover(s.runID)
		if running || ended {
			e.mu.Lock()
			e.running[s.job] = true
			e.mu.Unlock()
			go func(s started, task payload.Task) {
				defer func() { e.mu.Lock(); delete(e.running, s.job); e.mu.Unlock() }()
				out, err := e.Runner.Wait(ctx, s.runID, task.TimeoutS)
				if err != nil {
					e.Log.Printf("job %s: reattach: %v", s.job, err)
					return
				}
				if err := e.finish(ctx, s.job, &task, out); err != nil {
					e.Log.Printf("job %s: %v", s.job, err)
				}
			}(s, task)
			continue
		}
		err := e.Store.Tx(ctx, func(tx *sql.Tx) error {
			row, err := getRow(tx, s.job)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("UPDATE jobs SET state = 'interrupted', finished_at = ? WHERE job_id = ?", e.Now(), s.job); err != nil {
				return err
			}
			r := e.baseResult(tx, row, "interrupted")
			return e.emit(tx, r)
		})
		if err != nil {
			return err
		}
	}
	return nil
}
