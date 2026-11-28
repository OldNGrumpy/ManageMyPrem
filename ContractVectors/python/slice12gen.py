# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
"""Slice 12 vector sets (26 Nov): window_plan (N297: the server's creation planning and approval check against the
maintenance windows, E_NO_WINDOW) and after_job (N232: the executor's start check of JOB.after_job). Run from this
directory: python3 slice12gen.py ../testvectors"""
import json, os, sys
import ref

OUT = sys.argv[1] if len(sys.argv) > 1 else "../testvectors"


def write(name, spec, cases):
    with open(os.path.join(OUT, name + ".json"), "w") as f:
        json.dump({"set": name, "spec": spec, "cases": cases}, f, indent=1, sort_keys=True)
    print(f"{name}: {len(cases)} cases")


# 2026-11-23 is a Monday. Times in UTC seconds.
MON = 1795392000          # 2026-11-23 00:00 UTC
H, D = 3600, 86400
NIGHT = {"id": "lab-night", "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "start": "02:00", "end": "04:00", "tz": "Europe/Stockholm"}
WEEKEND = {"id": "weekend", "days": ["sat"], "start": "22:00", "end": "06:00", "tz": "UTC"}   # past midnight
TUE_UTC = {"id": "tue", "days": ["tue"], "start": "10:00", "end": "10:30", "tz": "UTC"}
ALWAYS = {"id": "always", "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"], "start": "00:00", "end": "24:00", "tz": "UTC"}
NY = {"id": "ny", "days": ["sun"], "start": "01:00", "end": "03:30", "tz": "America/New_York"}  # 2026-11-01 DST end

def fit(name, classes, now, nb, na, margin):
    r = ref.window_fits(classes, now, nb, na, margin)
    exp = {"code": "E_NO_WINDOW"} if r is None else {"code": "", "start": r[0], "end": r[1]}
    return {"name": "fit: " + name, "input": {"op": "fit", "classes": classes, "now": now, "not_before": nb, "not_after": na,
            "margin": margin}, "expect": exp}

def plan(name, classes, nb, v, margin, maxv, latest):
    r = ref.window_plan(classes, nb, v, margin, maxv, latest)
    exp = {"code": "E_NO_WINDOW"} if r is None else {"code": "", "not_before": r[0], "not_after": r[1]}
    return {"name": "plan: " + name, "input": {"op": "plan", "classes": classes, "not_before": nb, "validity": v, "margin": margin,
            "max_validity": maxv, "latest_not_before": latest}, "expect": exp}

N = [[NIGHT]]
cases = [
    # N297's lab case: created Mon 19:20 UTC, 24 h validity, approved Tue 09:24 UTC; lab-night 01:00-03:00 UTC.
    fit("N297 lab: approved 09:24 with not_after Tue 19:20, next lab-night Wed 01:00 UTC", N, MON + D + 9 * H + 24 * 60, MON + 19 * H + 20 * 60,
        MON + D + 19 * H + 20 * 60, 1800),
    fit("the same job approved Mon 20:00: Tue 01:00 UTC fits", N, MON + 20 * H, MON + 19 * H + 20 * 60, MON + D + 19 * H + 20 * 60, 1800),
    fit("occurrence starts exactly at not_after", N, MON, MON, MON + 1 * H, 1800),
    fit("occurrence starts a minute after not_after", N, MON, MON, MON + 1 * H - 60, 1800),
    fit("inside the window with the margin left", N, MON + 1 * H + 10 * 60, MON, MON + 6 * H, 1800),
    fit("inside the window, margin longer than what's left: tomorrow's occurrence is after not_after", N, MON + 2 * H + 40 * 60, MON,
        MON + 6 * H, 1800),
    fit("margin longer than the window itself", N, MON, MON, MON + 3 * D, 3 * H),
    fit("not_after already passed", N, MON + 5 * H, MON, MON + 4 * H, 600),
    fit("not_before in the future: counted from not_before", N, MON, MON + D, MON + D + 2 * H, 600),
    fit("past-midnight window: Saturday 23:00 UTC, the occurrence runs on into Sunday", [[WEEKEND]], MON + 5 * D + 23 * H, MON,
        MON + 5 * D + 23 * H + 600, 3 * H),
    fit("past-midnight window: Sunday 05:30 UTC, exactly the 30 min margin left", [[WEEKEND]], MON + 6 * D + 5 * H + 30 * 60, MON, MON + 8 * D, 1800),
    fit("past-midnight window: Sunday 23:00 UTC is outside (Saturday's window ended 06:00)", [[WEEKEND]], MON + 6 * D + 23 * H, MON,
        MON + 6 * D + 23 * H + 600, 600),
    fit("two classes: both must be open (Tuesday 10:00 UTC and lab-night never overlap)", [[NIGHT], [TUE_UTC]], MON, MON, MON + 7 * D, 600),
    fit("two classes: always and Tuesday 10:00", [[ALWAYS], [TUE_UTC]], MON, MON, MON + 7 * D, 600),
    fit("one class with two windows, either will do", [[NIGHT, TUE_UTC]], MON + 4 * H, MON, MON + 2 * D, 600),
    fit("no classes: never inside", [], MON, MON, MON + 7 * D, 600),
    fit("margin below a minute counts as a minute", [[TUE_UTC]], MON + D + 10 * H + 29 * 60, MON, MON + 2 * D, 10),
    fit("America/New_York on the DST end night (01:00-03:30 local)", [[NY]], 1793505600, 1793505600, 1793505600 + D, 2 * H),
    plan("fits as asked", N, MON + 23 * H, 6 * H, 1800, 86400, MON + 7 * D),
    plan("N297: 24 h from Tue 09:24 reaches Wednesday's lab-night: as asked", N, MON + D + 9 * H + 24 * 60, D, 1800, 2 * D, MON + D + 9 * H + 24 * 60 + D),
    plan("N297's job: 1 h asked from Tue 09:24 is extended to Wednesday's lab-night", N, MON + D + 9 * H + 24 * 60, H, 1800, D, MON + 3 * D),
    plan("extension capped by max_validity, still reaching the occurrence", N, MON + 5 * H, 3600, 1800, 22 * H, MON + 7 * D),
    plan("occurrence beyond max_validity: not_before moves to its start", [[TUE_UTC]], MON, 3600, 600, 4 * H, MON + 7 * D),
    plan("not_before moves, validity kept when longer than the occurrence", [[TUE_UTC]], MON, 3 * H, 600, 4 * H, MON + 7 * D),
    plan("no occurrence by latest_not_before (approval_max_age_s)", [[TUE_UTC]], MON + 2 * D, 3600, 600, 4 * H, MON + 3 * D),
    plan("latest_not_before before not_before", [[TUE_UTC]], MON + 2 * D, 3600, 600, 4 * H, MON),
    plan("margin longer than the window: never", N, MON, 3600, 3 * H, D, MON + 7 * D),
    plan("two classes that never overlap", [[NIGHT], [TUE_UTC]], MON, 3600, 600, D, MON + 7 * D),
    plan("always open", [[ALWAYS]], MON + 17, 3600, 600, D, MON + 7 * D),
]
write("window_plan", "N297 (26 Nov): a change/privileged job is approved only when a maintenance window occurrence with its start "
      "margin starts between max(now, not_before) and not_after (else E_NO_WINDOW), and creation plans its validity to reach the next "
      "occurrence within max_validity_s and the latest allowed not_before; Common 5.2, 8 step 6a, LLD Server 7.2, 7.4", cases)

J1, J2 = "01a20000-0000-7000-8000-000000000001", "01a20000-0000-7000-8000-000000000002"
DG = "sha256:" + "a" * 64
AJ = {"job_id": J1, "job_digest": DG}
aj = [
    ("not received yet: waits", {}),
    ("queued: waits", {J1: {"digest": DG, "state": "queued"}}),
    ("started: waits", {J1: {"digest": DG, "state": "started"}}),
    ("finished (script, no outcome): starts", {J1: {"digest": DG, "state": "finished"}}),
    ("finished wua.install outcome ok: starts", {J1: {"digest": DG, "state": "finished", "outcome": "ok"}}),
    ("finished wua.install outcome nothing_to_do: refused (N222's skip)", {J1: {"digest": DG, "state": "finished", "outcome": "nothing_to_do"}}),
    ("finished wua.install outcome failed: refused", {J1: {"digest": DG, "state": "finished", "outcome": "failed"}}),
    ("failed: refused", {J1: {"digest": DG, "state": "failed"}}),
    ("refused: refused", {J1: {"digest": DG, "state": "refused"}}),
    ("expired: refused", {J1: {"digest": DG, "state": "expired"}}),
    ("cancelled: refused", {J1: {"digest": DG, "state": "cancelled"}}),
    ("interrupted: refused", {J1: {"digest": DG, "state": "interrupted"}}),
    ("journal holds another digest under the job ID: refused", {J1: {"digest": "sha256:" + "b" * 64, "state": "finished"}}),
    ("another job finished, the named one not received: waits", {J2: {"digest": DG, "state": "finished"}}),
]
write("after_job", "N232 (26 Nov): the executor starts a JOB with after_job only when the named job is finished in its journal "
      "(a wua.install with install outcome ok); it waits (E_WINDOW, the job stays queued and still expires) while that job isn't "
      "received or hasn't ended, and refuses E_AFTER_JOB otherwise; Common 5.8, 8 step 7a",
      [{"name": n, "input": {"after_job": AJ, "journal": j}, "expect": {"result": ref.after_job(AJ, j)}} for n, j in aj])
