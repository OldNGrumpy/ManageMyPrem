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
   - **Kinds**: a list of alert kinds (for example `scan_too_old`, `missing_critical`). An empty list means every kind.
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

## Retries

Each mail is tried up to 5 times. After each failure, the next try waits 1, 5, 15 and then 60 minutes, so about 81 minutes in all.

Some failures mean the mail itself can't be delivered: the server refuses the recipient or the message with a 5xx reply, or the address is invalid. Those mails are given up at once.

Other failures are about the server or the config: connect, TLS, STARTTLS, AUTH, the token endpoint, the credentials, or a refused sender. When one of those happens, the check stops trying after the first failure. Every other mail due in that check counts the same failed attempt. So a mail server that is down costs one timeout per minute, not one per queued mail.

A mail that is given up gets the state `failed`, with `last_error` (a short code and a text without secrets). It also raises the alert `notify_failed` (severity `error`), but only one at a time: while one is open or acknowledged, no new one is raised. The next mail that gets through to the same address resolves it.

The worker's retention pass removes sent mails after 30 days and failed ones after 90 days. It uses the retention account. Queued mails are never removed.

## Data

| Table | What |
|---|---|
| `notify_recipients` | address (unique), enabled, min_severity, kinds (JSON array), note, created/updated by and at. Never deleted, only disabled |
| `notify_outbox` | one row per mail: recipient, address, kind (`alerts` or `test`), subject, body, alert IDs, highest severity, state (`queued`, `sent`, `failed`), attempts, next attempt, last error, created and sent times |
| `notify_state` | the baseline mark (one row) |
| `alerts.notified_at` | when the alert was taken |

The run-time account may insert into these tables and update only the columns that change: the recipient's filter, note and enabled flag, and the mail's state, attempts, next attempt, last error and sent time. It has no DELETE on any of them. The retention account may delete outbox rows. Run `mmp-admin db grants` again after `mmp-server migrate`.

Recipient changes are audited, with the old and new values, as `notify.recipient.add` and `notify.recipient.update`. Every test mail is audited as `notify.test`, with the address and the result.

## mmp-admin

| Command | What it does |
|---|---|
| `notify status [--json]` | Whether notifications are on, plus the server, TLS mode, auth mode, from address and GUI URL. No secrets |
| `notify test --to ADDRESS` | Sends a test mail at once, through the same path as the alerts, and prints the error if it fails. It is recorded in the outbox and audited. Run it as root so `systemd-creds` can decrypt the credential |
| `notify recipient add --address A [--min-severity S] [--kind K]... [--note T]` | Adds a recipient |
| `notify recipient list [--json]` | Lists the recipients |
| `notify recipient update [--min-severity S] [--kind K]... [--all-kinds] [--note T] ADDRESS\|ID` | Changes a recipient's filter or note |
| `notify recipient disable\|enable ADDRESS\|ID` | Stops or resumes a recipient's mails |
| `notify outbox [--state queued\|sent\|failed] [--limit N] [--json]` | The newest mails, with their last error |

## In the GUI

The **Notifications** page is under *Set up* in the sidebar (`/notifications`). It needs the `manage-devices` permission, the one that guards the other settings (Enrollment, the options on Groups and settings), so like those it is off in a totp-level session. Changes are plain form posts with the usual CSRF check; they are audited by the notify package (`notify.recipient.add`, `notify.recipient.update`, `notify.test`).

- **Mail server**: whether notifications are configured, host and port, TLS mode, authentication (and the login name for `password` and `oauth2`), the sender and the base of the links in the mails. It is read-only: the settings are in the config file and no secret is ever shown. Without `notify.smtp` the box says so and points here.
- **Recipients**: address, enabled, minimum severity, kinds (`all` when none are chosen), note, and who changed it last and when. *Add a recipient* takes an address, a minimum severity and the alert kinds as tick boxes; none ticked means every kind, also kinds that come later. *Edit* changes the severity, the kinds and the note. The address of a recipient cannot be changed: add the new one and disable the old one. *Disable* and *Enable* stop and resume the mail to one recipient.
- **Send a test mail**: sends at once through the same path as the alerts. The result, success or the error text (`connect: ...`, `not_configured: ...`), is shown as the message at the top of the page, and the mail appears in the outbox. The field starts empty: MMP does not keep e-mail addresses of its users.
- **Outbox**: the newest 50 mails with state (queued, sent, failed), recipient, subject, tries, when it was queued, the next try or the time it was sent, and the last error.

The links in the mails (`<gui_url>/alerts#alert-<id>`) open the Alerts page at the row of the alert.

## For the GUI

Package `mmp/server/internal/notify`:

- `ListRecipients`, `GetRecipient`, `FindRecipient`
- `AddRecipient`, `UpdateRecipient`, `SetRecipientEnabled` (each audited)
- `ListOutbox`
- `(*Service).SendTest`
- `(*Service).Status`

`notify.New(cfg, db, logger)` builds the service.

## Limits

- E-mail only. There are no other channels yet (webhooks, Teams, SMS).
- No mail when an alert is resolved, and no reminders for alerts that stay open.
- One mail server. No fallback server, and no per-recipient server.
- Plain text only. No HTML mail and no attachments.
- Addresses must be ASCII. There is no SMTPUTF8 support.
