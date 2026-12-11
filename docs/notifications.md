# E-mail notifications

MMP mails its alerts (the ones on the GUI's Alerts page) to the recipients you choose. Configure the mail server in `/etc/mmp/server.json` (`notify.smtp`). Choose who gets which alerts in the GUI, or with `mmp-admin notify recipient` before the GUI pages exist.

Without `notify.smtp`, nothing is sent. Alerts raised while notifications are off are never mailed later.

## Configuration

`notify` is a member of the server config, next to `db`, `tls` and the rest:

| Key | Default | Meaning |
|---|---|---|
| `notify.gui_url` | the first admin origin (`https://<rp_id>:9443`) | Base URL for the links in the mails (`<gui_url>/alerts#alert-<id>`). Set it when the GUI is reached under another name, for example behind a reverse proxy |
| `notify.smtp.host` | required | Mail server: a DNS name or an IP address |
| `notify.smtp.port` | 587 (`starttls`), 465 (`implicit`), 25 (`none`) | |
| `notify.smtp.tls` | `starttls` | `starttls`, `implicit` or `none`. See [TLS](#tls) |
| `notify.smtp.plaintext` | false | Must be `true` with `tls: "none"`, and is refused with the other modes |
| `notify.smtp.tls_server_name` | `host` | The name the server certificate must carry, for example when `host` is an IP address |
| `notify.smtp.ca_file` | none | Extra PEM CA bundle, trusted next to the system roots |
| `notify.smtp.from` | required | Envelope and header sender: a bare address (`mmp@example.com`). The display name is always "ManageMyPrem" |
| `notify.smtp.helo` | the first public name, else the node ID (host name) | EHLO name |
| `notify.smtp.auth` | `none` | `none`, `password`, `oauth2` or `certificate` |
| `notify.smtp.username` | none (`oauth2`: `from`) | `password`: the login. `oauth2`: the mailbox that sends (the `user=` of XOAUTH2) |
| `notify.smtp.password_credential` | none | `password`: name of the credential that holds the password |
| `notify.smtp.oauth2.token_url` | required for `oauth2` | Token endpoint (https) |
| `notify.smtp.oauth2.client_id` | required for `oauth2` | |
| `notify.smtp.oauth2.client_secret_credential` | required for `oauth2` | Name of the credential that holds the client secret |
| `notify.smtp.oauth2.scope` | none | For example `https://outlook.office365.com/.default` |
| `notify.smtp.oauth2.client_auth` | `post` | How the client authenticates at the token endpoint: `post` (in the form) or `basic` (HTTP Basic) |
| `notify.smtp.oauth2.ca_file` | none | Extra PEM CA bundle for the token endpoint |
| `notify.smtp.client_cert_file` | required for `certificate` | PEM client certificate (it may include the chain) |
| `notify.smtp.client_key_credential` | required for `certificate` | Name of the credential that holds the certificate's private key (PEM) |
| `notify.smtp.timeout_s` | 30 | For one mail, from connect to QUIT (5..300) |

`mmp-server` and `mmp-admin` check all of this at start and refuse a bad config with an error that names the key, for example `config: notify.smtp: auth password needs password_credential`. Unknown keys are errors too, so a `"password": "..."` typed into the config is refused. Secrets never go in the config file.

### Auth `none`: a relay that trusts the server's address

```json
"notify": {
  "smtp": { "host": "mail.example.com", "from": "mmp@example.com" }
}
```

STARTTLS on port 587, no AUTH. The mail server must relay for the MMP server's IP address.

### Auth `password`

```json
"notify": {
  "smtp": {
    "host": "mail.example.com", "port": 587, "from": "mmp@example.com",
    "auth": "password", "username": "mmp-relay", "password_credential": "mmp-smtp-password"
  }
}
```

MMP uses AUTH PLAIN when the server offers it, and LOGIN otherwise. A password is only ever sent over TLS.

### Auth `oauth2`: Microsoft 365 (client credentials)

```json
"notify": {
  "smtp": {
    "host": "smtp.office365.com", "port": 587, "from": "mmp@example.com",
    "auth": "oauth2",
    "oauth2": {
      "token_url": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
      "client_id": "<application (client) ID>",
      "client_secret_credential": "mmp-smtp-oauth2",
      "scope": "https://outlook.office365.com/.default"
    }
  }
}
```

MMP gets an app-only access token with the client-credentials grant. It keeps the token until one minute before it expires. It then logs in with SASL XOAUTH2 as `username` (default: `from`). If the server refuses a cached token, MMP fetches a new one and tries once more.

To set this up in Entra ID:

1. Register an application and create a client secret.
2. Under API permissions, add **Office 365 Exchange Online → Application permissions → SMTP.SendAsApp** and grant admin consent.
3. In Exchange Online PowerShell, register the app's service principal (`New-ServicePrincipal -AppId <client id> -ObjectId <enterprise app object id>`) and give it the mailbox: `Add-MailboxPermission -Identity mmp@example.com -User <service principal id> -AccessRights FullAccess`.
4. Make sure SMTP AUTH is enabled for the mailbox: `Set-CASMailbox -Identity mmp@example.com -SmtpClientAuthenticationDisabled $false`.

### Auth `oauth2`: another provider

```json
"oauth2": {
  "token_url": "https://idp.example.com/realms/example/protocol/openid-connect/token",
  "client_id": "mmp-mail", "client_secret_credential": "mmp-smtp-oauth2",
  "scope": "smtp", "client_auth": "basic"
}
```

Any server that accepts XOAUTH2 with a token from a client-credentials grant will work. `client_auth: "basic"` is for token endpoints that want the client secret in an Authorization header.

### Auth `certificate`: a client certificate as login

```json
"notify": {
  "smtp": {
    "host": "mail.example.com", "from": "mmp@example.com", "ca_file": "/etc/mmp/mail-ca.pem",
    "auth": "certificate", "client_cert_file": "/etc/mmp/smtp-client.crt", "client_key_credential": "mmp-smtp-client-key"
  }
}
```

MMP presents the certificate in the TLS handshake (STARTTLS or implicit). If the server offers AUTH EXTERNAL, MMP uses it, so the server maps the certificate to a login. Otherwise MMP sends no AUTH, and the certificate alone opens the relay (for example Postfix with `permit_tls_clientcerts`).

### `tls: "none"`

```json
"smtp": { "host": "192.0.2.25", "port": 25, "tls": "none", "plaintext": true, "from": "mmp@example.com" }
```

The mail goes unencrypted. This mode allows only `auth: "none"`, so no password, token or certificate can travel in the clear. Use it only for a relay on the same host or the same trusted segment.

## Credentials

Secrets are systemd credentials and are loaded the same way as the OIDC client secrets:

- In the units, MMP reads them from `$CREDENTIALS_DIRECTORY/<name>`.
- Outside a unit (`mmp-admin` as root), it decrypts `/etc/credstore.encrypted/<name>` with `systemd-creds`, or reads `/etc/credstore/<name>`.

| Credential (suggested name) | Holds | For |
|---|---|---|
| `mmp-smtp-password` | the password (one line) | `auth: "password"` |
| `mmp-smtp-oauth2` | the client secret (one line) | `auth: "oauth2"` |
| `mmp-smtp-client-key` | the private key (PEM) of `client_cert_file` | `auth: "certificate"` |

Seal one and give it to both units. Use `mmp-serve`, because the GUI's test mail runs there, and `mmp-worker`, because it sends the alerts:

```sh
read -rs PW && printf '%s' "$PW" | systemd-creds encrypt --name=mmp-smtp-password --with-key=auto - /etc/credstore.encrypted/mmp-smtp-password; unset PW
chmod 600 /etc/credstore.encrypted/mmp-smtp-password
mkdir -p /etc/systemd/system/mmp-serve.service.d /etc/systemd/system/mmp-worker.service.d
for u in mmp-serve mmp-worker; do
  printf '[Service]\nImportCredential=mmp-smtp-*\n' > /etc/systemd/system/$u.service.d/smtp.conf
done
systemctl daemon-reload && systemctl restart mmp-serve mmp-worker
```

`ImportCredential=` needs systemd 254 or later. On older systemd, use `LoadCredentialEncrypted=mmp-smtp-password:/etc/credstore.encrypted/mmp-smtp-password` instead.

MMP reads a credential when it sends its first mail. If it can't read it, the mail fails with the code `credential` and the credential's name, and is retried like any other failure.

Secrets never appear in the logs, in error texts, in the outbox, in audit rows or in alerts. As a last line of defence, any error text a mail server sends back has the password, client secret and access token replaced with `[redacted]`.

## TLS

- `starttls` (default): MMP connects in plain text, and the server must offer STARTTLS. If it doesn't, nothing is sent: no MAIL FROM, no AUTH. The mail fails with `starttls_missing`.
- `implicit`: TLS from the first byte (port 465).
- `none`: only with `"plaintext": true`, and only with `auth: "none"`.

MMP always verifies the server certificate against the system roots and `ca_file`, with the name `tls_server_name` (default `host`). TLS 1.2 is the minimum. An unverified server gets nothing.

## What is mailed, and when

The worker (`mmp-server worker`) checks once a minute, in a loop of its own, so a slow mail server never holds up rollouts or the job sweep. Each check does three things:

1. It takes every alert raised since the last check. Each alert is taken once, because `alerts.notified_at` is set in the same transaction that queues the mails.
2. For each enabled recipient, it picks the alerts that match the recipient's filters:
   - **Minimum severity**: alerts at or above it are sent. Severities rise in this order: `warning`, `error`, `high`, `critical`. An alert with an unknown severity counts as `error`.
   - **Kinds**: a list of alert kinds (for example `scan_too_old`, `missing_critical`, `standing_expiring`). An empty list means every kind, also kinds added later. The GUI offers the kinds MMP raises: `approver_key_clone_suspected`, `client_update_failed`, `enrollment_failures`, `job_rejected_by_device`, `logs_dropped`, `missing_critical`, `notify_failed`, `reboot_failed`, `reboot_outstanding`, `recovery_checkpoint_refused`, `result_job_mismatch`, `revocation_fork`, `rollout_stopped`, `scan_too_old`, `schedule_task_inactive`, `settings_out_of_baseline`, `standing_expired`, `standing_expiring`, `standing_handover_blocked`, `update_server_unavailable`. The three `standing_*` kinds are described in [standing-renewal.md](standing-renewal.md): a standing approval about to expire (`warning`), one that has expired while a schedule or rollout still uses it (`high`), and a renewal that doesn't cover what used the old approval (`high`).
3. It queues **one mail per recipient per check** (a digest), not one per alert. The subject says how many alerts there are and the highest severity, for example `[MMP] 3 alerts, highest critical`. A single alert gets a subject like `[MMP] critical: missing_critical on WIN-01`. A digest lists up to 50 alerts and counts the rest.

The mail is plain text (UTF-8, quoted-printable). For each alert it shows:

- the severity and kind
- the device
- the alert text
- when the alert was raised (UTC) and its number
- a link to the alert in the GUI

It also carries `Auto-Submitted: auto-generated`, so mail servers send no auto-replies.

A few rules decide what never gets mailed:

- **No backlog.** When notifications are off, the worker still moves a mark (`notify_state.baseline_alert_id`) up to the newest alert every minute. So turning them on, or starting a new installation with them on, mails only alerts raised after that point. If the worker restarts to pick up a new `notify.smtp`, alerts raised during the restart are still sent.
- **Resolved alerts.** An alert that was raised and resolved before the worker's check isn't mailed. There are no "resolved" mails yet.
- **Disabled recipients.** A disabled recipient gets no new mails. Mails already queued for it are still sent.
- **Unwanted alerts.** Alerts that no recipient wants are marked as taken anyway, so adding a recipient later doesn't mail them.

## Patch summary

Next to the alerts, MMP can mail a **patch summary** on a schedule: one plain-text mail with the patch status of the Overview page. It goes to the recipients that have **Patch summary** ticked. The tick is off by default. The alert filters (minimum severity, kinds) don't apply to it. A disabled recipient gets nothing.

### Schedule

The schedule is global. It is stored as four server options, set on the Notifications page and audited as `option.set` (old and new value, one row per option that changed):

| Option | Values | Default |
|---|---|---|
| `summary_schedule` | `off`, `daily`, `weekly` | `weekly` |
| `summary_weekday` | `monday` ... `sunday` (weekly only) | `monday` |
| `summary_hour` | 0 to 23, the hour of the zone | `7` |
| `summary_tz` | an IANA zone name, for example `Europe/Stockholm` | the server's `time_zone` (config), `UTC` when none is set |

The default zone is the server's `time_zone` in `/etc/mmp/server.json` (an IANA name such as `Europe/Stockholm`; `UTC` when the key is absent), which is also shown, read-only, on the About page and on Groups and settings. With `"time_zone": "Europe/Stockholm"` the default schedule is Monday 07:00 Stockholm time. It applies only while `summary_tz` has never been stored: a zone set on the page (or with the option) wins, also `UTC`, and a later change of `time_zone` doesn't move it. Saving the form with the zone that is the default at that moment stores nothing, so the summary keeps following `time_zone`. Changing `time_zone` moves the slot of a summary that has no stored zone, like changing the zone on the page; restart `mmp-server serve` and `worker` to apply it. Nobody gets the summary until a recipient is ticked.

A **slot** is one scheduled time: for example Monday 07:00 in `Europe/Stockholm`, which is 06:00 UTC in winter and 05:00 UTC in summer. The worker follows these rules:

- A slot is sent **once**. The worker queues the mails and records the slot (`notify_state.last_slot`, row `summary`) in one transaction, so a restart or a second worker never sends it twice.
- **Catch-up.** If the worker was down at the slot, or notifications were not configured, the mail is still sent when the worker comes back, up to 6 hours after the slot, and once. Later than that the slot is skipped.
- A slot that does not exist because the clock jumps over it (02:00 on the day clocks go forward) is the same wall time one hour later. A repeated hour (clocks go back) is one slot.
- **No backlog.** The first time the worker runs after the upgrade it only records the newest slot. Changing the schedule does the same: it never sends a summary for a time that has already passed.
- Sending needs `notify.smtp`. Without it nothing is queued, and a slot passed meanwhile is not sent later (outside the 6 hours).

"Send a summary now" (and `mmp-admin notify summary --send`) queues a summary outside the schedule. It does not use up the next slot.

### Content

The counting rules are the Overview page's, so the numbers match its tiles, Needs attention and Most widespread lists: only security updates count, a device whose scan is too old is left out of the missing counts, and a device has one status, the first that matches (`never_scanned`, `scan_too_old`, `missing_critical`, `missing_security`, `restart_pending`, `unknown`).

1. **Devices**: fully patched x of N; missing security updates, and how many of those miss `critical security` updates; restart pending; scan too old; security status unknown; never scanned.
2. **Change since** the previous period (a day for a daily schedule, a week otherwise): devices missing security updates then and now, from the daily counts (`patch_daily`). Left out when there is no scan data for the day a period ago.
3. **Needs attention**: up to 20 devices that are not fully patched, worst status first and then most critical updates missing, with the missing counts and the time of the last scan (UTC). More are counted: `... and 5 more`.
4. **Most widespread missing security updates**: the top 10 by number of devices.
5. **Alerts**: the open and acknowledged alerts by severity, and the number raised in the period.
6. **Installed software changes** in the period: a count per kind of change (installed, upgraded, downgraded, changed, removed) and up to 20 lines with host, name, change and `from → to`. The counts stop at 1000 (`1000+`).
7. A link to the Overview (`<gui_url>/`).

Host names, update titles and software names come from the devices. In the body they are cut to one line and to a maximum length, with control characters turned into spaces. The **subject** is made only of the date and numbers (`[MMP] Patch summary 2026-12-10: 6 of 7 devices need attention`), so a device can never put anything in a header. The mail goes through the outbox like every other mail (kind `summary`), with the same retries.

Example (a test fleet):

```
Subject: [MMP] Patch summary 2026-12-10: 6 of 7 devices need attention

ManageMyPrem patch summary
Made 2026-12-10 09:00 UTC, covering the time since 2026-12-03 09:00 UTC.

DEVICES (7 active)
  Fully patched               1 of 7
  Missing security updates    2  (1 of them missing critical security)
  Restart pending             2
  Scan too old (over 3 days)  1
  Security status unknown     1
  Never scanned               1

CHANGE SINCE 2026-12-03
  Devices missing security updates: 1 then, 2 now (+1)
  Of those, missing critical security: 1 then, 1 now (no change)
  (Devices with a scan not older than 3 days, as the Overview chart counts them.)

NEEDS ATTENTION (6 of 7 devices, worst first)
  HOST    STATUS            MISSING                                          LAST SCAN (UTC)
  LNX-03  never scanned     -                                                never
  LNX-02  scan too old      4 security, 0 non-security                       2026-12-05 09:00
  WIN-01  missing critical  2 critical security, 3 security, 1 non-security  2026-12-10 08:00
  WIN-02  missing security  0 critical security, 1 security, 0 non-security  2026-12-10 07:00
  LNX-04  restart pending   0 security, 0 non-security                       2026-12-10 08:00
  LNX-05  security unknown  security unknown, 3 non-security                 2026-12-10 08:00

MOST WIDESPREAD MISSING SECURITY UPDATES (top 10; devices with a scan that is too old are left out)
  DEVICES  UPDATE
  2 of 7   KB5000001 2026-12 Cumulative Update (Critical)
  1 of 7   KB5000002 .NET Security Update (Important)
  1 of 7   openssl 3.0.1 → 3.0.2

ALERTS
  Open alerts: 4 (1 critical, 1 high, 2 warning)
  Raised in the period: 3

INSTALLED SOFTWARE CHANGES IN THE PERIOD
  1 installed, 2 upgraded, 1 removed
  HOST    SOFTWARE        CHANGE     VERSION
  WIN-01  Contoso Editor  upgraded   4.1 → 4.2
  LNX-01  bash            upgraded   5.2-1 → 5.2-2
  LNX-01  htop            installed  - → 3.3
  LNX-04  oldtool         removed    1.0 → -

-- 
Sent by ManageMyPrem. Who gets the patch summary, and when, is set on the Notifications page.
Overview: https://mmp.example.com:9443/
```

## Retries

Each mail is tried up to 5 times. After each failure, the next try waits 1, 5, 15 and then 60 minutes, so about 81 minutes in all.

Some failures mean the mail itself can't be delivered: the server refuses the recipient or the message with a 5xx reply, or the address is invalid. Those mails are given up at once.

Other failures are about the server or the config: connect, TLS, STARTTLS, AUTH, the token endpoint, the credentials, or a refused sender. When one of those happens, the check stops trying after the first failure. Every other mail due in that check counts the same failed attempt. So a mail server that is down costs one timeout per minute, not one per queued mail.

A mail that is given up gets the state `failed`, with `last_error` (a short code and a text without secrets). It also raises the alert `notify_failed` (severity `error`), but only one at a time: while one is open or acknowledged, no new one is raised. The next mail that gets through to the same address resolves it.

The worker's retention pass removes sent mails after 30 days and failed ones after 90 days. It uses the retention account. Queued mails are never removed.

## Data

| Table | What |
|---|---|
| `notify_recipients` | address (unique), enabled, min_severity, kinds (JSON array), note, summary (gets the patch summary), created/updated by and at. Never deleted, only disabled |
| `notify_outbox` | one row per mail: recipient, address, kind (`alerts`, `summary` or `test`), subject, body, alert IDs, highest severity, state (`queued`, `sent`, `failed`), attempts, next attempt, last error, created and sent times |
| `notify_state` | the alert baseline mark (row `alerts`) and the last patch-summary slot sent (row `summary`, `last_slot`) |
| `alerts.notified_at` | when the alert was taken |

The run-time account may insert into these tables and update only the columns that change: the recipient's filter, note, patch-summary tick and enabled flag, the last slot of the summary, and the mail's state, attempts, next attempt, last error and sent time. It has no DELETE on any of them. The retention account may delete outbox rows. Run `mmp-admin db grants` again after `mmp-server migrate`.

Recipient changes are audited, with the old and new values, as `notify.recipient.add` and `notify.recipient.update`. Every test mail is audited as `notify.test`, with the address and the result. A summary sent outside the schedule is audited as `notify.summary`, with the addresses and the subject.

## mmp-admin

| Command | What it does |
|---|---|
| `notify status [--json]` | Whether notifications are on, plus the server, TLS mode, auth mode, from address and GUI URL. No secrets |
| `notify test --to ADDRESS` | Sends a test mail at once, through the same path as the alerts, and prints the error if it fails. It is recorded in the outbox and audited. Run it as root so `systemd-creds` can decrypt the credential |
| `notify summary [--send] [--to ADDRESS]` | Without `--send`: prints the patch summary (subject and text) as it would be mailed now, and sends nothing. With `--send`: queues it for the enabled recipients with the tick, or for `--to ADDRESS` only; the server sends it within a minute. Audited as `notify.summary` |
| `notify recipient add --address A [--min-severity S] [--kind K]... [--note T] [--summary on\|off]` | Adds a recipient. `--summary on` gives it the patch summary (default off) |
| `notify recipient list [--json]` | Lists the recipients |
| `notify recipient update [--min-severity S] [--kind K]... [--all-kinds] [--note T] [--summary on\|off] ADDRESS\|ID` | Changes a recipient's filter, note or patch-summary tick |
| `notify recipient disable\|enable ADDRESS\|ID` | Stops or resumes a recipient's mails |
| `notify outbox [--state queued\|sent\|failed] [--limit N] [--json]` | The newest mails, with their last error |

## In the GUI

The **Notifications** page is under *Set up* in the sidebar (`/notifications`). It needs the `manage-devices` permission, the one that guards the other settings (Enrollment, the options on Groups and settings), so like those it is off in a totp-level session. Changes are plain form posts with the usual CSRF check; they are audited by the notify package (`notify.recipient.add`, `notify.recipient.update`, `notify.test`, `notify.summary`, `option.set`).

- **Mail server**: whether notifications are configured, host and port, TLS mode, authentication (and the login name for `password` and `oauth2`), the sender and the base of the links in the mails. It is read-only: the settings are in the config file and no secret is ever shown. Without `notify.smtp` the box says so and points here.
- **Recipients**: address, enabled, minimum severity, kinds (`all` when none are chosen), patch summary (yes or no), note, and who changed it last and when. *Add a recipient* takes an address, a minimum severity and the alert kinds as tick boxes; none ticked means every kind, also kinds that come later. A **Patch summary** tick box gives the recipient the scheduled summary. *Edit* changes the severity, the kinds, the tick and the note. The address of a recipient cannot be changed: add the new one and disable the old one. *Disable* and *Enable* stop and resume the mail to one recipient.
- **Patch summary**: the schedule (off, daily or weekly; the weekday for weekly; the hour; the time zone), when the next summary goes out (in the zone and in UTC), the last slot handled, and how many enabled recipients have the tick. *Send a summary now* queues one for all of them at once. Both forms need `manage-devices` like the rest of the page.
- **Send a test mail**: sends at once through the same path as the alerts. The result, success or the error text (`connect: ...`, `not_configured: ...`), is shown as the message at the top of the page, and the mail appears in the outbox. The field starts empty: MMP does not keep e-mail addresses of its users.
- **Outbox**: the newest 50 mails with state (queued, sent, failed), recipient, subject, tries, when it was queued, the next try or the time it was sent, and the last error.

The links in the mails (`<gui_url>/alerts#alert-<id>`) open the Alerts page at the row of the alert.

## For the GUI

Package `mmp/server/internal/notify`:

- `ListRecipients`, `GetRecipient`, `FindRecipient`
- `AddRecipient`, `UpdateRecipient`, `SetRecipientEnabled` (each audited)
- `ListOutbox`
- `(*Service).SendTest`
- `GetSchedule`, `SetSchedule` (audited), `(Schedule).Latest`, `Next`, `Due`
- `(*Service).BuildSummary`, `(*Service).SendSummary`
- `(*Service).Status`

`notify.New(cfg, db, logger)` builds the service.

## Limits

- E-mail only. There are no other channels yet (webhooks, Teams, SMS).
- No mail when an alert is resolved, and no reminders for alerts that stay open.
- One patch-summary schedule for everyone: no schedule or content choice per recipient.
- One mail server. No fallback server, and no per-recipient server.
- Plain text only. No HTML mail and no attachments.
- Addresses must be ASCII. There is no SMTPUTF8 support.
