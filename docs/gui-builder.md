# The builder: tasks written in the GUI, signed with mmp-sign

Decided on 1 Dec 2026 from a mockup; steps 1 and 2 of the plan are built (the task form and the signing round). No N-numbers are assigned yet.

Before the builder a new task took a manifest file, a script file, a copy to the server and two rounds of `mmp-admin export`, `mmp-sign sign` and `mmp-admin import` (the TASK, then the CATALOG). That route still works. The builder is the same round with a form in front and one file each way.

## What it does

1. **Catalog › New task** opens a form: name, task ID, version, operating systems, the script, parameters, risk, account, network, restart, timeout, result format. A parameter has a kind (text, Windows path, Linux path, number, one of a list, yes or no, own pattern); the kind writes the spec, so nobody writes a pattern unless they pick "own pattern". **New version from this** on a script task's page starts from that task with the next version.
2. The draft is saved on the server (`builder_drafts`, migration 0020). It is checked on every save: the TASK schema and semantic rules, that the version isn't imported, and the check `mmp-sign` runs on a draft (`draft.Check`), which also gives the effective risk and the signatures the task needs.
3. **Save and continue** shows what the signers will be asked to sign. **Create signing request** (step-up) fixes the draft and builds the request: the TASK draft and, when "Add it to the catalog in the same signing round" is ticked (the default), the CATALOG draft that adds the task and takes its older active version out.
4. The request page offers one file, `<task>-<version>.mmpreq`. On the signing workstation: `mmp-sign sign --key KEY FILE.mmpreq`. Each object gets its own review and its own prompt (`Type yes to sign the task:`, then `Type yes to sign the catalog:`). A no to the catalog leaves the task signed but not offered to devices. `mmp-sign` writes `FILE.mmpsigned`.
5. The signed file is handed back on the request page (step-up). The server imports it with the checks of `mmp-admin import`.

A task that was signed without the catalog is imported as "Not active". **Add to the catalog** on its page creates a request with only the CATALOG draft.

## Trust

- The GUI holds no key and signs nothing. A draft is the author's text; a request is what the server made of it. A server that was tampered with could build something else, as it could with `mmp-admin export`: the review in `mmp-sign`, on the signer's workstation, is where a person sees what the keys sign. It shows the whole script.
- `mmp-sign` treats each draft of a request exactly as a draft file: the same check, review and journal entry. The request's title is shown as "named by the server (not signed, not verified)".
- An upload can import only the objects its request was built for, by digest (`object_digest`, `catalog_digest`), and only with signatures that verify. Anything else in the file refuses the whole upload before anything is imported. POLICY, BASELINE, REVOCATION and DEVICE_RECORD can't come in this way.
- A CATALOG draft of a request lists an item that isn't signed yet. The server can't put that item's envelope into the draft's context, so `mmp-sign` adds it right after it signed the item (`signreq.Attach`); the catalog's review then shows the item as ADDED. The context is not part of what is signed. A catalog whose new item didn't get all its signatures in the run isn't offered.
- Permission `author` (new; the default `admin` role holds it, `operator` and `approver` don't). It needs a webauthn-level session, like `approve`, `manage-users` and `manage-devices`. Creating a request and handing a signed file back need a step-up; a step-up doesn't lose the uploaded file (it travels in the pending action, N336).
- Audit: `builder.draft`, `builder.request`, `builder.request_cancel`, `builder.discard`, `builder.upload`, and the usual `import` rows with the user as actor.

## A request that is out of date

A request's CATALOG draft has the next generation number. If another catalog is imported first, the number is taken and the import would refuse the request's catalog. The request page says so; "Cancel the request and edit the draft" turns it back into a draft, and a new request is built on the newest catalog. If the signed file of an out-of-date request is uploaded anyway, the task is imported and the catalog refused; the task can then be added to the catalog from its page.

## A new version replaces the old one

With the box ticked, the request's catalog takes the task's other active versions out (decided 1 Dec). Jobs of a version that isn't in the newest catalog can't be created, so:

- a schedule that uses the old version stops creating jobs until it is pointed at the new one (`mmp-admin schedule put`);
- a rollout of the old version that hasn't ended gets its remaining rings refused;
- a standing approval that lists task digests doesn't cover the new version.

The form and the summary page name the schedules and rollouts that use the version being replaced. Moving the schedules along from the form is step 3 of the plan and not built.

## Files

- `mmp-request/v1` (`.mmpreq`): `request_id`, `installation_id`, `title` (display text), `objects` (drafts in signing order, at most 8). `mmp-sign` saves the signatures collected back into it after every object, for the next signer of an M-of-N rule.
- `mmp-signed/v1` (`.mmpsigned`): `request_id`, `installation_id`, `envelopes` (the objects that have all their signatures). At most 640 KiB at upload.

## Where it is

- `mmp-server/internal/builder`: the form (`form.go`), drafts, checks, requests and the upload (`builder.go`).
- `mmp-server/internal/signreq`: the two file formats and `Attach`.
- `mmp-server/cmd/mmp-sign/request.go`: `mmp-sign review|sign` on a request file.
- `mmp-server/internal/export`: `CatalogWith` (a catalog draft that lists an item of the same request).
- `mmp-server/internal/gui/builder.go` and the templates `taskdraft`, `taskconfirm`, `sigrequest`, `sigrequests`; the Catalog page and the task page have the buttons.
- Tests: `internal/builder` (the round with the real `mmp-sign` binary: two prompts, a declined catalog, replace, the catalog-only request, refused uploads, an out-of-date request), `internal/gui` `TestBuilderFlow` and `TestBuilderCSRF`, and `TestBrowser` (the form in Chromium up to the request file).

## Not done

- Configuration items in the builder (step 4); `mmp-admin export config-item` is the route for them.
- Moving schedules to the new version from the form, and the affected standing approvals (step 3).
- `mmp-sign` fetching open requests from the server (step B).
- Built-in tasks, artifact tasks, a sandbox profile and list parameters can't be written in the form. A copy keeps a sandbox profile and list parameters as they are.
- After the upgrade, re-apply the database grants (`mmp-admin db grants`): the run-time account needs its grants on `builder_drafts`.
