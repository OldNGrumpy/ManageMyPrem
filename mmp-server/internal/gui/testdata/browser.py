# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Headless Chromium run of the GUI for TestBrowser (browser_test.go): a CDP virtual authenticator holds the test
# user's ES256 credential; the script signs in, opens every main page (a screenshot each), approves a job in the
# browser, creates a job through the form, writes a task in the builder up to its signing request, searches the logs with
# htmx and signs in with the fake OIDC provider. Any console error or CSP violation fails
# the run. Usage: python3 -I browser.py CONF.json
import json
import sys

from playwright.sync_api import sync_playwright

conf = json.load(open(sys.argv[1]))
base, shots = conf["base"], conf["shots"]
problems = []


def shot(page, name):
    page.screenshot(path=f"{shots}/{name}.png", full_page=True)
    print("screenshot", name)


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": False, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
    cdp.send("WebAuthn.addCredential", {"authenticatorId": aid, "credential": {
        "credentialId": conf["credential_id"], "isResidentCredential": False, "rpId": conf["rp_id"],
        "privateKey": conf["private_key"], "signCount": 10}})

    # Signed out: a page redirects to the sign-in page.
    page.goto(base + "/devices")
    assert page.url.startswith(base + "/login"), page.url
    shot(page, "01-sign-in")
    page.fill("input[name=user]", conf["user"])
    page.click("#login-form button[type=submit]")
    page.wait_for_url(base + "/devices", timeout=15000)
    page.goto(base + "/")
    page.wait_for_selector("text=pending approvals")
    shot(page, "02-dashboard")

    for name, path in [("03-devices", "/devices"), ("04-device", "/devices/" + conf["device"]), ("05-jobs", "/jobs"),
                       ("06-approvals", "/approvals"), ("08-rollouts", "/rollouts"), ("09-schedules", "/schedules"),
                       ("10-standing", "/standing/" + conf["standing"]), ("11-catalog", "/catalog"), ("12-trust", "/trust"),
                       ("14-alerts", "/alerts"), ("15-audit", "/audit"), ("16-users", "/users"), ("17-enrollment", "/enrollment"), ("17b-notifications", "/notifications"),
                       ("18-about", "/about")]:
        resp = page.goto(base + path)
        assert resp.status == 200, (path, resp.status)
        shot(page, name)

    # Notifications: add a recipient through the form, a refused one, a test mail that fails (no mail server here).
    page.goto(base + "/notifications")
    assert "smtp.example.com:587" in page.inner_text("main") and "oncall@example.com" in page.inner_text("main")
    page.fill("input[name=address]", "new@example.com")
    page.select_option("form[action='/notifications/recipients'] select[name=min_severity]", "error")
    page.check("form[action='/notifications/recipients'] input[value=rollout_stopped]")
    page.fill("form[action='/notifications/recipients'] input[name=note]", "added in the browser")
    page.click("form[action='/notifications/recipients'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "new@example.com added as a recipient" in page.inner_text(".flash"), page.inner_text("main")
    before = len(problems)
    page.fill("form[action='/notifications/recipients'] input[name=address]", "not an address")
    page.click("form[action='/notifications/recipients'] button[type=submit]")
    page.wait_for_selector(".error", timeout=10000)
    # The refused form answers 400 on purpose; Chromium logs that one status as a console error.
    expected = [m for m in problems[before:] if "status of 400" in m]
    assert len(expected) == 1, problems[before:]
    problems.remove(expected[0])
    shot(page, "17c-notifications-refused")
    page.goto(base + "/notifications")
    page.fill("form[action='/notifications/test'] input[name=to]", "me@example.com")
    page.click("form[action='/notifications/test'] button[type=submit]")
    page.wait_for_selector(".flash", timeout=30000)
    assert "Test mail to me@example.com failed" in page.inner_text(".flash"), page.inner_text(".flash")
    page.click("tr:has-text('new@example.com') button:has-text('Disable')")
    page.wait_for_selector(".flash", timeout=10000)
    assert "Recipient disabled" in page.inner_text(".flash")
    shot(page, "17d-notifications-test-failed")

    # Patch summary: change the schedule, tick a recipient, queue a summary now.
    page.goto(base + "/notifications")
    assert "Patch summary" in page.inner_text("main") and "weekly on monday at 07:00 UTC" in page.inner_text("main")
    f = "form[action='/notifications/summary']"
    page.select_option(f + " select[name=mode]", "daily")
    page.fill(f + " input[name=hour]", "6")
    page.fill(f + " input[name=zone]", "Europe/Stockholm")
    page.click(f + " button[type=submit]")
    page.wait_for_selector(".flash", timeout=10000)
    assert "Patch summary schedule saved" in page.inner_text(".flash"), page.inner_text("main")
    assert "daily at 06:00 Europe/Stockholm" in page.inner_text("main")
    page.click("tr:has-text('new@example.com') summary:has-text('Edit')")
    page.check("tr:has-text('new@example.com') input[name=summary]")
    page.click("tr:has-text('new@example.com') details button[type=submit]")
    page.wait_for_selector(".flash", timeout=10000)
    assert "Recipient updated" in page.inner_text(".flash")
    page.click("tr:has-text('new@example.com') button:has-text('Enable')")
    page.wait_for_selector(".flash", timeout=10000)
    page.click("form[action='/notifications/summary/send'] button[type=submit]")
    page.wait_for_selector(".flash", timeout=10000)
    assert "Patch summary queued for 1 recipient" in page.inner_text(".flash"), page.inner_text(".flash")
    assert "[MMP] Patch summary" in page.inner_text("main")
    shot(page, "17e-notifications-patch-summary")

    # A browser approval of the waiting change job (simple-mode POLICY allows it from this origin).
    page.goto(base + "/approvals/" + conf["approve_job"])
    page.wait_for_selector("#approve-button")
    shot(page, "07a-review")
    page.click("#approve-button")
    page.wait_for_function("() => /approvals complete|Not approved/.test(document.getElementById('approve-msg').textContent)", timeout=20000)
    msg = page.inner_text("#approve-msg")
    print("approval:", msg)
    assert "approvals complete" in msg, msg
    shot(page, "07b-approved")

    # Logs with htmx: the result table is swapped in, the URL follows.
    page.goto(base + "/logs")
    page.fill("input[name=text]", "ops-test")
    page.click("form.filters button[type=submit]")
    page.wait_for_selector("#results td:has-text('token=***')", timeout=10000)
    print("logs url:", page.url, "htmx:", page.evaluate("typeof htmx"))
    assert "text=ops-test" in page.url, page.url
    assert page.locator("#results").inner_text().count("ops-test") == 2
    shot(page, "13-logs")

    # Layout: every checkbox shares a row with its text (bounding boxes overlap vertically) and sits left of it, on
    # the job form (devices, outside-window) and the rollout form (devices, urgent).
    def check_rows(path):
        page.goto(base + path)
        rows = page.locator("label.pick, label.check")
        n = rows.count()
        assert n >= 3, (path, n)
        for i in range(n):
            row = rows.nth(i)
            cb = row.locator("input[type=checkbox]").bounding_box()
            tx = row.locator("span").first.bounding_box()
            assert cb and tx, (path, i)
            overlap = min(cb["y"] + cb["height"], tx["y"] + tx["height"]) - max(cb["y"], tx["y"])
            assert overlap > 0, f"{path} row {i}: checkbox {cb} and text {tx} aren't on one line"
            assert cb["x"] + cb["width"] <= tx["x"], f"{path} row {i}: the checkbox isn't left of its text"
            assert abs((cb["y"] + cb["height"] / 2) - (tx["y"] + tx["height"] / 2)) < 6, f"{path} row {i}: not centred"
        print("layout ok:", path, n, "rows")
    check_rows("/jobs/new")
    check_rows("/rollouts/new")

    # Zebra striping: neighbouring data rows differ, and so do neighbouring device rows.
    def bg(loc):
        return loc.evaluate("e => getComputedStyle(e).backgroundColor")
    page.goto(base + "/jobs")
    assert bg(page.locator("table tr:nth-child(2) > td").first) != bg(page.locator("table tr:nth-child(3) > td").first), "no table stripes"
    page.goto(base + "/jobs/new")
    assert bg(page.locator("label.pick").nth(0)) != bg(page.locator("label.pick").nth(1)), "no picker stripes"

    # Names first: times are shown in the browser's time zone, with UTC (marked as UTC) on hover.
    page.goto(base + "/jobs")
    t0 = page.locator("table.jobs time.t").first
    assert t0.get_attribute("data-local") == "1", "times aren't converted to local time"
    assert "UTC" not in t0.inner_text(), t0.inner_text()
    t0.hover()
    tip = t0.evaluate("e => getComputedStyle(e, '::after').content")
    assert tip.startswith('"UTC'), tip
    print("time:", t0.inner_text(), "| hover:", tip)
    shot(page, "05d-jobs-utc-hover")
    assert "Times are in your browser" in page.inner_text("#tznote")
    # IDs are short chips with the whole ID behind Copy.
    chip = page.locator("table.jobs .idchip").first
    assert len(chip.locator("button.copy").get_attribute("data-copy")) == 36
    assert "…" in chip.inner_text()

    # A labelled job through the form: the preview follows the label, the list shows it, the label is marked unsigned.
    page.goto(base + "/jobs/new?device=" + conf["job_device"])
    page.select_option("select[name=task]", conf["task"])
    assert page.inner_text("#listed-as").endswith(" on ubuntu-host"), page.inner_text("#listed-as")
    page.fill("input[name=label]", "Check uptime before the upgrade")
    assert page.inner_text("#listed-as") == "Check uptime before the upgrade"
    page.fill("input[name=not_before]", "2031-01-15T02:00")
    assert page.inner_text("#nb-text").startswith("UTC "), page.inner_text("#nb-text")
    assert len(page.input_value("input[name=not_before_utc]")) == 17
    shot(page, "05e-job-new-label")
    page.fill("input[name=not_before]", "")
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "job created" in page.inner_text(".flash"), page.inner_text("main")
    assert page.inner_text("h1") == "Check uptime before the upgrade"
    assert "not signed" in page.inner_text(".titlebar .unsigned")
    shot(page, "05f-job-labelled")
    page.goto(base + "/jobs")
    assert page.locator("table.jobs a.strong:has-text('Check uptime before the upgrade')").count() == 1
    # N382: several devices make a batch, which has its own page with its jobs and the cancel; the request can
    # also be cancelled on the Approvals page.
    page.goto(base + "/jobs/new")
    page.select_option("select[name=task]", conf["batch_task"])
    page.fill("input[name=label]", "Scan both Windows hosts")
    for host in ("WS2025-HOST", "WIN11-HOST"):
        page.locator("label.pick", has_text=host).locator("input[name=device]").check()
    assert page.inner_text("#listed-as") == "Scan both Windows hosts"
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "/batches/" in page.url and "batch of" in page.inner_text(".flash"), page.inner_text("main")
    assert page.inner_text("h1") == "Scan both Windows hosts"
    assert page.locator("form[action$='/cancel'] button.danger").count() == 1
    shot(page, "05g-batch")
    batch_url = page.url.split("?")[0]
    page.goto(base + "/approvals")
    card = page.locator("article.req", has_text="Scan both Windows hosts")
    assert card.count() == 1 and "not signed" in card.inner_text()
    card.locator("details.cancel summary").click()
    shot(page, "06b-approvals-cancel")
    page.once("dialog", lambda d: d.accept())
    card.locator("details.cancel input[name=reason]").fill("browser test")
    card.locator("details.cancel button.danger").click()
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert page.url.startswith(base + "/approvals") and "cancelled" in page.inner_text(".flash"), page.inner_text("main")
    page.goto(batch_url)
    assert "nothing left to cancel" in page.inner_text("main")

    # Search by name and by label; a whole ID goes straight to its page.
    page.goto(base + "/search?q=uptime")
    assert page.locator("table.hits a:has-text('Check uptime before the upgrade')").count() == 1
    assert page.locator("table.hits td.kind:has-text('Rollout')").count() == 1
    shot(page, "21-search")
    page.goto(base + "/search?q=" + conf["device"])
    assert page.url == base + "/devices/" + conf["device"], page.url
    page.goto(base + "/rollouts")
    page.click("table a.strong")
    page.wait_for_selector("h2:has-text('Rings')")
    shot(page, "08b-rollout")
    page.goto(base + "/schedules")
    shot(page, "09-schedules")

    # New schedule, Edit, Delete (09a-09h): the form with the browser's time zone, a preview that says each run
    # waits for an approval, one under a standing approval, a created and a changed schedule, the delete page.
    assert page.locator("a.button:has-text('New schedule')").count() == 1
    page.click("a.button:has-text('New schedule')")
    page.wait_for_url("**/schedules/new")
    assert page.input_value("#tz") != "", "no time zone"
    shot(page, "09a-schedule-new")
    page.fill("#name", "browser-package-upgrade")
    page.select_option("#task", conf["change_task"])
    page.locator("input[name=device][value='" + conf["job_device"] + "']").check()
    page.check("input[name=freq][value=monthly]")
    page.select_option("select[name=month]", "2")
    page.select_option("select[name=monthday]", "TU")
    page.fill("#hour", "2")
    page.fill("#minute", "30")
    page.fill("#tz", "Europe/Stockholm")
    page.click("button[value=preview]")
    page.wait_for_selector("section.preview")
    assert "FREQ=MONTHLY;BYDAY=2TU;BYHOUR=2;BYMINUTE=30" in page.inner_text("section.preview")
    assert "Each run waits for an approval" in page.inner_text("section.preview"), page.inner_text("section.preview")
    assert page.locator("section.preview dd div:has-text('02:30')").count() >= 5
    assert page.input_value("#name") == "browser-package-upgrade" and page.locator("input[name=device]:checked").count() == 1
    shot(page, "09b-schedule-preview-approval")
    # A read-only task under a standing approval that covers it: nobody is asked per run.
    page.goto(base + "/schedules/new")
    page.fill("#name", "browser-windows-scan")
    page.select_option("#task", conf["batch_task"])
    page.locator("input[name=device][value='" + conf["device"] + "']").check()
    page.fill("#hour", "7")
    page.fill("#minute", "50")
    page.fill("#tz", "Europe/Stockholm")
    page.click("button[value=preview]")
    page.wait_for_selector("section.preview")
    page.select_option("#standing", conf["form_standing"])
    page.click("button[value=preview]")
    page.wait_for_selector("section.preview")
    assert "Runs under the standing approval" in page.inner_text("section.preview"), page.inner_text("section.preview")
    shot(page, "09c-schedule-preview-standing")
    page.click("button[value=save]")
    page.wait_for_url("**/schedules/*?done=*")
    assert "schedule created" in page.inner_text(".flash"), page.inner_text("main")
    assert "browser-windows-scan" in page.inner_text("h1")
    shot(page, "09d-schedule-page")
    page.click("a.button:has-text('Edit')")
    page.wait_for_url("**/edit")
    assert page.input_value("#hour") == "7" and page.input_value("#minute") == "50" and page.input_value("#standing") == conf["form_standing"]
    page.fill("#hour", "8")
    shot(page, "09e-schedule-edit")
    page.click("button[value=save]")
    page.wait_for_url("**/schedules/*?done=*")
    assert "schedule saved" in page.inner_text(".flash") and "08:50" in page.inner_text("main"), page.inner_text("main")
    page.click("button:has-text('Disable')")
    page.wait_for_selector("text=schedule disabled")
    assert page.locator("button:has-text('Enable')").count() == 1
    page.click("button:has-text('Enable')")
    page.wait_for_selector("text=schedule enabled")
    page.click("a.button:has-text('Delete')")
    page.wait_for_url("**/delete")
    shot(page, "09f-schedule-delete")
    page.click("button:has-text('Delete schedule')")
    page.wait_for_url(base + "/schedules?done=*")
    assert "browser-windows-scan" not in page.inner_text("table")

    # Monthly on a day of the month, and the tag snapshot (09g-09j).
    page.goto(base + "/schedules/new")
    page.fill("#name", "browser-monthly-day")
    page.select_option("#task", conf["batch_task"])
    page.locator("input[name=device][value='" + conf["device"] + "']").check()
    page.check("input[name=freq][value=monthly]")
    page.check("input[name=monthmode][value=day]")
    page.select_option("select[name=dom]", "-1")
    page.fill("#hour", "22")
    page.fill("#minute", "15")
    page.fill("#tz", "Europe/Stockholm")
    page.click("button[value=preview]")
    page.wait_for_selector("section.preview")
    assert "FREQ=MONTHLY;BYMONTHDAY=-1;BYHOUR=22;BYMINUTE=15" in page.inner_text("section.preview")
    assert "monthly on the last day at 22:15" in page.inner_text("section.preview"), page.inner_text("section.preview")
    assert page.locator("section.preview dd div:has-text('22:15')").count() >= 5
    shot(page, "09g-schedule-monthly-day")
    page.goto(base + "/schedules")
    assert "1 new matching" in page.inner_text("table"), page.inner_text("table")
    shot(page, "09h-schedules-new-matching")
    page.click("table a:has-text('canary-uptime')")
    page.wait_for_selector("h2:has-text('Tag and class matching')")
    main = page.inner_text("main")
    assert "monthly on day 15 at 03:00" in main and "+1 new" in main and "−1 no longer matching" in main, main
    assert "Matched when last updated (" in main and "2 devices" in main, main
    shot(page, "09i-schedule-matching")
    page.click("a.button:has-text('Update tag/class matching')")
    page.wait_for_url("**/rematch")
    rev = page.inner_text("main")
    assert "Would be added (1)" in rev and "WIN11-HOST" in rev and "Would be removed (1)" in rev and "rhel-host" in rev, rev
    assert "not included until someone updates the matching" in rev
    shot(page, "09j-schedule-rematch-review")
    page.click("button:has-text('Update matching')")
    page.wait_for_url("**/schedules/*?done=*")
    assert "matching updated: 1 device(s) added, 1 removed" in page.inner_text(".flash"), page.inner_text("main")
    assert "+0 new" in page.inner_text("main") and "Up to date" in page.inner_text("main")
    shot(page, "09k-schedule-matching-updated")
    page.click("a.button:has-text('Edit')")
    page.wait_for_url("**/edit")
    assert page.is_checked("input[name=freq][value=monthly]") and page.is_checked("input[name=monthmode][value=day]") and page.input_value("select[name=dom]") == "15"
    page.goto(base + "/standing")
    shot(page, "10b-standing-list")

    # Standing approvals that run out: the list's Expires column, the alert, the Overview count, Renew and its result.
    lst = page.inner_text("main")
    assert "Expires" in lst and "Renewal pending" in lst, lst
    assert page.locator("tr:has-text('Ubuntu: nightly uptime check') .pill.tone-warn:has-text('Expires')").count() == 1
    assert page.locator("tr:has-text('Windows lab: daily Windows Update scan') .pill.tone-warn:has-text('Expires')").count() == 0
    page.goto(base + "/")
    assert "expire within 7 days" in page.inner_text("main"), page.inner_text("main")
    shot(page, "10c-overview-standing-expiring")
    page.goto(base + "/alerts")
    assert "standing_expiring" in page.inner_text("main") and "Ubuntu: nightly uptime check" in page.inner_text("main")
    shot(page, "10d-alerts-standing-expiring")
    page.goto(base + "/standing/" + conf["expiring"])
    assert "no renewal yet" in page.inner_text("main"), page.inner_text("main")
    shot(page, "10e-standing-expiring")
    page.fill("#renew-days", "30")
    page.click("button:has-text('Renew')")
    page.wait_for_url("**/standing/*?done=*")
    assert "Renews" in page.inner_text("main") and "renewal of" in page.inner_text("main"), page.inner_text("main")
    shot(page, "10f-standing-renewal-created")
    page.goto(base + "/standing/" + conf["expiring"])
    assert "Renewal pending signature" in page.inner_text("main") and "mmp-approve approve" in page.inner_text("main")
    assert page.locator("form[action$='/renew']").count() == 0
    shot(page, "10g-standing-renewal-pending")
    page.goto(base + "/standing")
    shot(page, "10h-standing-list-renewals")

    # Patch status: the Updates page by device and by update, the two actions into the job form with several devices
    # ticked and the task chosen, the device page's Updates tab with its chart, and the "scan too old" option.
    page.goto(base + "/devices")
    assert page.locator("nav.side a.on, nav.side a:has-text('Updates') .cnt").count() >= 1
    assert page.locator("nav.side a[href='/updates'] .cnt").inner_text() == "4", page.inner_text("nav.side")
    page.goto(base + "/updates")
    assert page.locator("nav.side a.on:has-text('Updates')").count() == 1
    rows = page.locator("table.updates tbody tr")
    assert rows.count() == 4, rows.count()
    win_row = rows.filter(has_text="WIN11-HOST")
    assert "Missing critical" in win_row.inner_text() and "First 100 of 214 listed" in win_row.inner_text(), win_row.inner_text()
    cells = win_row.locator("td.num").all_inner_texts()
    assert cells == ["9", "200", "5"], cells
    assert rows.filter(has_text="rhel-host").locator("td.num").all_inner_texts() == ["–", "unknown", "20"]
    assert "Scan too old" in rows.filter(has_text="WS2025-HOST").inner_text()
    assert "Installed since the scan" in rows.filter(has_text="ubuntu-host").inner_text()
    # No device ticked: the two buttons are off. Tick two Windows hosts: they say how many, and lead to the form.
    assert page.locator("#updates-form button[type=submit]").first.is_disabled()
    page.locator("tr:has-text('WIN11-HOST') input[name=device]").check()
    page.locator("tr:has-text('WS2025-HOST') input[name=device]").check()
    assert page.locator("#updates-form .selcount").first.inner_text() == "2"
    assert page.locator("#updates-form button[type=submit]").first.is_enabled()
    shot(page, "22-updates")
    page.click("#updates-form button[value=install]")
    page.wait_for_url("**/jobs/new?**")
    assert page.locator("input[name=device]:checked").count() == 2
    assert page.eval_on_selector("select[name=task]", "e => e.options[e.selectedIndex].textContent").startswith("wua.install"), "the install task isn't chosen"
    assert page.input_value("textarea[name=params]") == "all_security=true", page.input_value("textarea[name=params]")
    assert "Chosen for you" in page.inner_text(".note")
    shot(page, "22c-job-new-from-updates")
    page.goto(base + "/updates")
    page.check("#sel-all")
    assert page.locator("input[name=device]:checked").count() == 4
    page.click("#updates-form button[value=scan]")
    page.wait_for_url("**/jobs/new?**")
    assert page.locator("input[name=device]:checked").count() == 4
    assert "Windows devices and Linux devices need different tasks" in page.inner_text(".note")
    # Filters.
    page.goto(base + "/updates")
    page.click("a.chip:has-text('Missing critical')")
    assert page.locator("table.updates tbody tr").count() == 1
    page.goto(base + "/updates?q=libexample7")
    assert page.locator("table.updates tbody tr").count() == 1 and "ubuntu-host" in page.inner_text("table.updates")
    page.goto(base + "/updates")
    page.click("a.chip:has-text('By update')")
    page.wait_for_url("**view=update")
    assert page.locator("table.updates tbody tr").count() > 10
    assert "Missing on" in page.inner_text("table.updates thead")
    assert page.locator("table.updates td:has-text('2026-12 Cumulative Update for Windows 11 24H2')").count() == 1
    shot(page, "22b-updates-by-update")
    # The device page: Summary and Updates tabs.
    page.goto(base + "/devices/" + conf["device"])
    assert page.locator("nav.tabs a.on").inner_text() == "Summary"
    assert page.locator("h2:has-text('Inventory (newest')").count() == 0
    page.click("nav.tabs a:has-text('Updates')")
    page.wait_for_url("**?tab=updates")
    assert page.locator("nav.tabs a.on").inner_text().startswith("Updates")
    assert page.locator("table.updates tbody tr").count() == 100
    chart = page.locator("svg.chart")
    assert chart.get_attribute("width") and chart.get_attribute("height") and chart.get_attribute("role") == "img"
    assert chart.locator("title").first.text_content().startswith("Missing updates per day")
    assert chart.locator("desc").text_content().startswith("Bar chart, one bar per day with a scan")
    assert chart.locator("rect").count() >= 8
    inst = page.locator("a:has-text('Job: wua.install on WIN11-HOST')")
    assert inst.count() == 2, inst.count()
    assert page.locator("td:has-text('Present at the first inventory')").count() == 2
    assert page.locator("td:has-text('Not through a job ManageMyPrem knows of')").count() == 1
    assert "Build 10.0.26100.2000 → 10.0.26100.3000" in page.inner_text("main")
    shot(page, "23-device-updates")
    page.goto(base + "/devices/" + conf["job_device"] + "?tab=updates")
    assert "Repositories" in page.inner_text("main") and page.locator("td:has-text('ubuntu-security')").count() == 1
    assert "Kernel 6.8.0-40-generic → 6.8.0-41-generic" in page.inner_text("main")
    shot(page, "23b-device-updates-linux")
    # CSV exports: the buttons download a file with the page's filters; the report page, on screen and as print.
    page.goto(base + "/updates?f=critical")
    with page.expect_download() as dl:
        page.click("a.chip:has-text('Export CSV')")
    assert dl.value.suggested_filename.startswith("mmp-updates-by-device-") and dl.value.suggested_filename.endswith(".csv"), dl.value.suggested_filename
    raw = open(dl.value.path(), "rb").read()
    assert raw.startswith(b"\xef\xbb\xbf") and b"WIN11-HOST" in raw and b"ubuntu-host" not in raw, raw[:200]
    page.goto(base + "/devices/" + conf["device"] + "?tab=updates")
    with page.expect_download() as dl:
        page.click("a.chip:has-text('Export CSV')")
    assert "WIN11-HOST" in dl.value.suggested_filename, dl.value.suggested_filename
    page.goto(base + "/software")
    with page.expect_download() as dl:
        page.click("a.chip:has-text('Export CSV')")
    assert dl.value.suggested_filename.startswith("mmp-software-"), dl.value.suggested_filename
    page.click("a.chip:has-text('Print report')")
    page.wait_for_url("**/reports/patch")
    assert page.locator("h1").inner_text() == "Patch report"
    assert page.locator("nav.side a.on").inner_text() == "Reports"
    assert page.locator("svg.chart").count() >= 2
    assert page.locator("svg.chart").first.get_attribute("role") == "img"
    assert "UTC" in page.inner_text(".repmeta") and "by" in page.inner_text(".repmeta")
    shot(page, "25-report")
    page.click("a.chip:has-text('Last 30 days')")
    page.wait_for_url("**days=30")
    assert "last 30 days" in page.inner_text(".repmeta")
    shot(page, "25b-report-30-days")
    page.goto(base + "/reports/patch?days=90")
    assert "last 90 days" in page.inner_text(".repmeta")
    shot(page, "25c-report-90-days")
    page.goto(base + "/reports/patch")
    # The Print button calls window.print() (replaced here, a headless browser has no print dialog).
    page.evaluate("window.__printed = 0; window.print = function () { window.__printed++; }; 0")
    page.click("#print-report")
    assert page.evaluate("window.__printed") == 1
    page.emulate_media(media="print")
    assert not page.locator("nav.side").is_visible() and not page.locator("header").is_visible() and not page.locator("#print-report").is_visible()
    assert page.evaluate("getComputedStyle(document.body).color") == "rgb(0, 0, 0)"
    assert page.evaluate("getComputedStyle(document.querySelector('table.rep thead')).display") == "table-header-group"
    assert page.evaluate("getComputedStyle(document.querySelector('.pagebreak')).breakBefore") == "page"
    shot(page, "25d-report-print")
    page.pdf(path=f"{shots}/25e-report.pdf", format="A4")
    page.emulate_media(media="screen")
    # The option: days, saved, shown again, put back.
    page.goto(base + "/groups")
    page.fill("#scan-days", "4")
    page.click("form[action='/options/scan-age'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "too old after 4 days" in page.inner_text(".flash"), page.inner_text("main")
    assert page.input_value("#scan-days") == "4"
    shot(page, "23c-groups-option")
    page.fill("#scan-days", "3")
    page.click("form[action='/options/scan-age'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "after 3 days" in page.inner_text(".flash")
    # The patch-status retention option, under "Patch status": saved, shown again, put back.
    page.fill("#patch-retention-days", "90")
    page.click("form[action='/options/patch-retention'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "Patch-status history is now kept for 90 days" in page.inner_text(".flash"), page.inner_text("main")
    assert page.input_value("#patch-retention-days") == "90"
    shot(page, "23c-groups-patch-retention")
    page.fill("#patch-retention-days", "180")
    page.click("form[action='/options/patch-retention'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "kept for 180 days" in page.inner_text(".flash")
    # The software retention option sits on the same page: saved, shown again, put back.
    page.fill("#software-days", "365")
    page.click("form[action='/options/software-retention'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "kept for 365 days" in page.inner_text(".flash"), page.inner_text("main")
    assert page.input_value("#software-days") == "365"
    shot(page, "23d-groups-software-retention")
    page.fill("#software-days", "180")
    page.click("form[action='/options/software-retention'] button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "kept for 180 days" in page.inner_text(".flash")

    # A job through the form.
    page.goto(base + "/jobs/new?device=" + conf["job_device"])
    page.check("label.pick:has-text('rhel-host') input")
    shot(page, "05c-job-new")
    page.uncheck("label.pick:has-text('rhel-host') input")
    page.select_option("select[name=task]", conf["task"])
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    print("job form:", page.url, page.inner_text(".flash, .error"))
    assert "job created" in page.inner_text(".flash")
    shot(page, "05b-job-created")

    # Run again: the button on a finished job opens the New job form filled in from it (nothing is created yet);
    # the preview shows the label, the parameters are in the box, and submitting creates a job like any other.
    page.goto(base + "/jobs/" + conf["again_job"])
    page.click("a.button:has-text('Run again')")
    page.wait_for_url("**/jobs/new?again=" + conf["again_job"])
    assert "Filled in from" in page.inner_text(".note"), page.inner_text("main")
    assert page.input_value("select[name=task]") == conf["again_task"]
    assert page.input_value("textarea[name=params]") == "count=3\ndry=true\nhosts=alpha,beta\nnote=a=b\npath=/var/log/my app", page.input_value("textarea[name=params]")
    assert page.input_value("input[name=label]") == "Check the log folder"
    assert page.inner_text("#listed-as") == "Check the log folder", page.inner_text("#listed-as")
    assert page.locator("input[name=device]:checked").count() == 1
    assert page.locator("label.pick:has-text('ubuntu-host') input:checked").count() == 1
    assert page.is_checked("input[name=outside_window]")
    assert page.input_value("input[name=not_before]") == ""
    shot(page, "24-run-again")
    page.uncheck("input[name=outside_window]")  # keeps the new job out of the approvals the later steps look at
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "job created" in page.inner_text(".flash"), page.inner_text("main")
    assert page.inner_text("h1") == "Check the log folder"

    # The builder: a task written in the form, the summary, the signing request (ada signed in a moment ago, so no
    # step-up). The kind select switches the limit fields in place (mmp.js); the task ID is suggested from the name.
    page.goto(base + "/catalog")
    page.click("text=New task")
    page.wait_for_selector("#task-form")
    page.fill("#name", "List a folder (Windows)")
    assert page.input_value("#task_id") == "list.a.folder.windows", page.input_value("#task_id")
    page.fill("#task_id", "lab.win.listdir")
    page.fill("#body", "$p = $MMP.params.path\nGet-ChildItem -LiteralPath $p | ForEach-Object { $_.Name }\n")
    page.click("button[name=add_param]")
    page.wait_for_selector("#p0_name")
    page.fill("#p0_name", "path")
    assert page.is_visible("#p0_maxlen") and not page.is_visible("#p0_min")
    page.select_option("#p0_kind", "number")
    assert page.is_visible("#p0_min") and not page.is_visible("#p0_maxlen")
    page.select_option("#p0_kind", "winpath")
    page.fill("#p0_default", "C:\\")
    shot(page, "22-task-draft")
    page.click("button[name=do][value=request]")
    page.wait_for_url("**/confirm")
    assert "a Windows path" in page.inner_text("main") and "Get-ChildItem" in page.inner_text("pre")
    shot(page, "23-task-confirm")
    page.click("text=Create signing request")
    page.wait_for_url("**/catalog/requests/**")
    assert "mmp-sign sign --key KEY lab.win.listdir-1.0.0.mmpreq" in page.inner_text("pre.cmd")
    with page.expect_download() as dl:
        page.click("text=Download lab.win.listdir-1.0.0.mmpreq")
    assert dl.value.suggested_filename == "lab.win.listdir-1.0.0.mmpreq", dl.value.suggested_filename
    shot(page, "24-signing-request")
    page.goto(base + "/catalog")
    assert page.locator("td:has-text('Waiting for signature')").count() == 1
    shot(page, "11b-catalog-drafts")

    # Builder step 3 (N385): a new version of a task two schedules use. The summary page ticks the schedule that can
    # move and greys out the one whose standing approval lists only the old digest, with the reason.
    page.goto(base + "/catalog/" + conf["batch_task"])
    page.click("text=New version from this")
    page.wait_for_selector("#task-form")
    page.click("button[name=do][value=request]")
    page.wait_for_url("**/confirm")
    box = page.locator("section.replbox")
    assert "leaves the catalog" in box.inner_text()
    assert page.is_checked("label.check:has-text('windows-wua-scan ') input[name=move]")
    assert page.is_disabled("label.check.off:has-text('win11-scan-pinned') input[name=move]")
    assert "lists only the old version" in box.inner_text(), box.inner_text()
    shot(page, "23b-task-confirm-replace")

    # The hostile log text is shown as text, never run.
    page.goto(base + "/logs?text=not+markup")
    assert page.locator("#results td:has-text('<script>alert')").count() == 1

    # Slice 11b: OIDC sign-in in a fresh context. The provider (another site) redirects back; the callback page
    # continues same-site so the SameSite=Strict session cookie is sent; alice is admin through her group.
    ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
    p2 = ctx2.new_page()
    p2.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    p2.on("pageerror", lambda e: problems.append(f"page error: {e}"))
    p2.goto(base + "/devices")
    assert p2.url.startswith(base + "/login"), p2.url
    shot(p2, "01b-sign-in-oidc")
    p2.click("a[data-provider=kc]")
    p2.wait_for_url(base + "/devices", timeout=15000)
    assert "alice (kc)" in p2.inner_text("header"), p2.inner_text("header")
    print("oidc sign-in:", p2.url, p2.inner_text("header .who").strip())
    resp = p2.goto(base + "/access")
    assert resp.status == 200, resp.status
    assert p2.locator("td:has-text('mmp-admins')").count() >= 1
    shot(p2, "19-roles")
    # Step-up (N335, N336): alice's sign-in is 10 minutes old, so New code on Users leads to the step-up page, which
    # goes on to the provider by itself; the provider (another site) sends her back to the waiting action.
    p2.goto(base + "/users")
    before = len(problems)
    p2.click("tr:has-text('alice (kc)') form button[type=submit]")
    p2.wait_for_url(base + "/resume/*", timeout=15000)
    # The step-up page answers 403 on purpose (the action was refused); Chromium logs that one status as a console
    # error. Anything else stays a problem.
    expected = [m for m in problems[before:] if "status of 403" in m]
    assert len(expected) == 1, problems[before:]
    problems.remove(expected[0])
    # N336: the refused New code waits on /resume; one click finishes it.
    assert "registration code (purpose" in p2.inner_text("main"), p2.inner_text("main")
    shot(p2, "20a-stepup-resume")
    p2.click("main form button[type=submit]")
    p2.wait_for_selector("text=shown only now", timeout=10000)
    print("oidc step-up: code shown after the provider's fresh sign-in")
    shot(p2, "20-stepup-code")
    # Sign out: the MMP session ends and the page continues to the provider's end_session_endpoint, which sends the
    # browser back to the sign-in page (RP-initiated logout).
    p2.click("header .who button[type=submit]")
    p2.wait_for_url(base + "/login?state=*", timeout=15000)
    print("oidc sign-out:", p2.url.split("?")[0])
    resp = p2.goto(base + "/devices")
    assert p2.url.startswith(base + "/login"), p2.url
    ctx2.close()

    # Software: the page, a title, the device tab; every link of the tab works and nothing is escaped wrongly.
    page.goto(base + "/software")
    assert page.locator("nav.side a.on:has-text('Software')").count() == 1
    assert "openssl" in page.inner_text("table.software") and "7-Zip" in page.inner_text("table.software")
    shot(page, "24-software")
    page.click("table.software a:has-text('7-Zip')")
    page.wait_for_url("**/software/title?**")
    assert "WIN11-HOST" in page.inner_text("table.software") and "Upgraded" in page.inner_text("main"), page.inner_text("main")
    shot(page, "24b-software-title")
    page.goto(base + "/devices/" + conf["device"] + "?tab=software")
    assert page.locator("nav.tabs a.on").inner_text() == "Software"
    assert "Already there when MMP first listed it" in page.inner_text("main")
    shot(page, "24c-device-software")
    page.click("nav.tabs a:has-text('Updates')")
    assert page.locator("nav.tabs a.on").inner_text() == "Updates"
    browser.close()

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("browser run ok")
