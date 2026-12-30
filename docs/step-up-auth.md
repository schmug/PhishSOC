# Step-Up Authentication: App-Layer WebAuthn

PhishSOC enforces **per-send step-up authentication** for high-risk outbound email
(Tier ≥ 1 sends). When the composer detects a risky send, the user completes an
in-page **WebAuthn** assertion (Touch ID / Windows Hello / a security key) with
`userVerification: "required"`. The server verifies the assertion inside the
Worker, binds it to the Access-authenticated identity and the exact send payload,
and only then mints the one-shot confirmation token the send must carry.

This replaces the previous two-Access-app topology (issue #376). That design put a
second Access application on `/api/v1/confirm` of the same hostname as the main
app; both emitted a `CF_Authorization` cookie, the step-up path was nested inside
the main app's scope, and the browser sent **both** identically-named cookies to
`/api/v1/confirm`. Access read the wrong one and re-challenged forever — a verified
cookie collision (Access logs: 51 ALLOWED / 0 blocked), with no clean same-hostname
fix. WebAuthn removes the second Access app entirely: no popup, no cross-site
redirect, no cookie collision.

---

## 1. Topology

There is now **one** Cloudflare Access application — the main app
(`inbox.cortech.online/*`, audience `POLICY_AUD`). It remains the SSO/identity
layer. WebAuthn is an application-layer second factor mounted *behind* that
middleware:

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/webauthn/authenticate/options` | main Access JWT | Issue a fresh, payload-bound assertion challenge |
| `POST /api/v1/webauthn/authenticate/verify` | main Access JWT | Verify the assertion, mint the confirm token |
| `POST /api/v1/webauthn/register/options` | main Access JWT (**interactive only**) | Begin enrollment (first key, or 2nd-key step-up gate) |
| `POST /api/v1/webauthn/register/verify` | main Access JWT (**interactive only**) | Store the new credential |

Because every route runs after the main Access middleware, the verified Access
identity (`sub` + optional `email`) is on the request context (`c.var.accessIdentity`,
see `workers/lib/access-identity.ts`). `sub` is the per-user trust anchor; `email`
is present only for interactive SSO sessions and gates enrollment away from service
tokens / the MCP server.

### Tier classification

Every send is classified into three tiers by `classifySend` in
`workers/security/send-risk.ts`. `assessSendRisk` (`workers/lib/send-risk-assess.ts`)
gathers the mailbox state the stateful rules need and is called by both the preflight
endpoint and the send gate, so the tier the composer shows is the tier the gate enforces.

| Tier | Trigger | Action |
|---|---|---|
| 0 | Internal-only recipients; external recipients who are all established correspondents *when opted in* (below) | No restriction |
| 1 | External recipient, > 10 recipients, macro-enabled Office or disk-image attachment, lookalike/IDN link, bloom-only threat-intel link hit, reply/forward of a *tagged* message to an external recipient, reply/forward of a flagged (quarantined, blocked, phishing, or BEC) message to internal recipients only | WebAuthn step-up required |
| 2 | BEC/credential keywords, executable or operator-blocklisted attachment, lookalike recipient domain, confirmed threat-intel link hit, reply/forward of a flagged message to an external recipient, or agent-authored Tier-1 (except an answer to someone who wrote first, below) | WebAuthn step-up required + composer confirm phrase |
| LLM (raise only) | AI classifier on the text the user wrote: `victim_response` or `malicious_outbound` → 2; `data_exposure` → 2 to an external recipient, 1 internal-only; `suspicious` → 1; `safe` → no change. Timeout → `llm_unavailable` reason, no change; other model error → 1 | Final tier is `max(rules, LLM)`, then the agent bump |

**Stateful signals.** The mailbox DO keeps a `recipient_graph` (migration 32): one
row per address the mailbox has sent to, written only when a row lands in SENT — so
history can only grow through sends the gate already allowed, and inbound mail never
feeds it. It drives:

- **First-time recipients** — named in the reasons (no tier change).
- **Lookalike recipient domain** — a domain the mailbox has never sent to that is a
  near-miss (edit distance, `rn`/`vv`/`0`/`1` confusables) of a domain it writes to
  regularly, or the mailbox's own name under another suffix (`acme.co` for
  `acme.com`). Once a user confirms a send to a domain it is not re-flagged.
- **Established-correspondent trust** (opt-in, `security.send_risk.trust_known_recipients`,
  default **off**) — when every external recipient has been sent to at least twice,
  first more than 7 days ago and last within a year, the external-recipient rule alone
  does not require step-up. Every other rule still applies. Agent-authored drafts and
  MCP sends never get this trust. Off by default because step-up on every external
  send is what stops a stolen session from writing to the vendors the mailbox already
  knows.

**Answers to someone who wrote first.** An agent-authored draft stays at Tier 1, so it
takes the passkey but not the typed recipient, when all of these hold: it replies to a
received message the security scan allowed, its only external recipient is that
message's sender, no other rule raised the tier, and it is sent from the app or API.
Agent drafts to anyone else, or that trip another rule, are still Tier 2.

The flagged-thread rule reads the stored verdict of the message being replied to or
forwarded (the route's email id, or `in_reply_to` on `POST /emails` and preflight).
Each lookup is best-effort: a failed read drops only the rules that depend on it and
never lowers the tier below what the stateless rules decide.

**Outbound LLM classifier** (`workers/security/send-risk-llm.ts`, default **on**,
`security.send_risk.llm_enabled`). A Workers AI chat model classifies what the user
wrote as `safe`, `victim_response` (complying with a scam: payment details, gift-card
codes, passwords or MFA codes), `malicious_outbound` (the text is itself phishing or
spam), `data_exposure` (secrets or personal data) or `suspicious`. Misdirected mail
is left to the rules above. The verdict enters `classifySend` as `context.llm` and can
only raise the tier and add a reason (`AI classifier: victim_response (0.87)`), never
lower it or remove one. It runs on every channel, API and MCP; agent-authored drafts
get an extra prompt hint.

- **Only authored text.** A reply or forward quote (the `<blockquote>` from
  `buildQuotedReplyBlock`, or the composer's "Forwarded message:" block) is split out
  and passed as separately delimited context, so forwarding a phish to the security
  team is not `malicious_outbound`. A block counts as a quote only when its text is
  found in the message being replied to (`getSendContext` returns that message's
  sender, subject and body); an edited quote, or anything else in quote markup, is
  classified as authored text. A reply subject equal to the original's is treated as
  context too. Both parts go through `sanitizeForClassifier`.
- **Model.** `security.send_risk.classifier_model`, default `DEFAULT_CLASSIFIER_MODEL`.
  It does not inherit the inbound `classifierModel`, and `typesafe/*` models are
  ignored: outbound mail is the organisation's own data and must not leave for a
  third-party model.
- **Caching.** Preflight runs the model with a 5 s budget and stores the verdict in
  the mailbox DO (`send_risk_llm_cache`, migration 33) for 15 minutes, keyed on a
  SHA-256 of the model and the classifier input (subject, authored text, quoted
  context, agent flag). The key ignores recipients and is not the step-up payload
  hash, so a preview taken before recipients settle still matches the send. The
  composer re-runs preflight 1.5 s after the subject or body stops changing (600 ms
  after a recipient change), so the cache is usually warm. The gate uses a cached
  verdict; on a miss it runs the model with a 2.5 s budget. Timeouts, errors and
  unparseable output are never cached.
- **Fail modes.** Timeout or AbortError → `llm_unavailable` reason, no tier change
  (the rules still apply). Any other model error → tier 1 (`llm_error`). Unparseable
  output or an unknown label → `suspicious`.
- **Default on** because it can add step-up but never remove it. The cost is extra
  step-up when the model over-flags, mostly on internal sends, which the rules leave
  at tier 0. Turn it off per mailbox, domain or org in Security settings.

**Audit.** Every SENT row stores the gate decision in `emails.send_risk` as
`{ v, tier, reasons, confirmed }`, where `confirmed` records whether a step-up token
was verified. The email view shows it as a "send risk" badge.

**Tier mismatches.** If the gate computes a higher tier than the client stepped up for
(a body edited after the last preview, say), it answers `401 confirmation_required`
with its `risk`. The composer adopts that tier — asking for the confirm phrase at
Tier 2 — so the next attempt steps up at the right level.

The send gate (`workers/lib/send-risk-gate.ts`) and the one-shot confirm-token
contract (`workers/lib/confirm-token.ts`: `payloadHash` binding, HS256, 60 s TTL,
`jti` replay protection in `BLOOM_KV`) are **unchanged** — WebAuthn changes only how
the token is minted.

### The four invariants enforced on `authenticate/verify`

1. **Fresh, payload-bound, one-shot challenge.** Issued server-side, stored in D1,
   bound to `(sub, payloadHash)`, consumed atomically with `DELETE … RETURNING` so a
   replayed or failed attempt cannot reuse it.
2. **Identity binding (load-bearing).** The asserted credential's `user_sub` MUST
   equal the request's Access `sub`. This is what stops an attacker with their own
   enrolled passkey + a stolen warm session from confirming someone else's send.
3. **User verification required.** Biometric / PIN, not bare presence.
4. **Full server verify.** RP ID, origin, challenge match, signature, and
   sign-counter regression, via `@simplewebauthn/server` (no hand-rolled crypto).

---

## 2. Configuration

### Vars (`wrangler.jsonc`)

| Var | Value | Notes |
|---|---|---|
| `RP_ID` | `inbox.cortech.online` | WebAuthn Relying Party ID — the effective domain (no scheme/port). MUST match the deployed hostname or every assertion is rejected. |
| `RP_ORIGIN` | `https://inbox.cortech.online` | The exact origin asserted in `clientDataJSON`. Validated on every verify. |

### Bindings

- **`WEBAUTHN_DB`** — D1 database (the first in the project). Stores
  `webauthn_credentials` and `webauthn_challenges` (schema in
  `migrations/webauthn/0001_init.sql`).
- **`BLOOM_KV`** — already bound; carries the one-shot confirm-token `jti`.

### Secrets (`wrangler secret put`)

| Secret | Purpose |
|---|---|
| `CONFIRMATION_TOKEN_SECRET` | HS256 signing key for the one-shot confirm JWT (`openssl rand -hex 32`) |
| `TEAM_DOMAIN` / `POLICY_AUD` | Main Cloudflare Access app (unchanged) |
| `SECURITY_ALERT_WEBHOOK_URL` | **Optional.** Out-of-band webhook for first-passkey (TOFU) enrollment alerts (see §6). When set, a first-key registration POSTs the `webauthn.first_key_registered` audit payload here. When unset, only the `console.log` audit line is emitted. |

> The legacy `STEP_UP_AUD` secret is **no longer used** and should be deleted (see
> the runbook below).

### One-time D1 setup

```bash
wrangler d1 create phishsoc-webauthn
# Copy the returned database_id into wrangler.jsonc d1_databases[0].database_id
wrangler d1 migrations apply phishsoc-webauthn --remote
```

---

## 3. Enrollment-first rollout

The rollout is **enrollment-first, then enforce**:

1. Deploy this build. The send gate still requires a confirm token for Tier ≥ 1,
   but the token is now minted only by a WebAuthn assertion.
2. Each operator enrolls a passkey in **Settings → Passkeys** (`app/components/PasskeyPanel.tsx`).
   The first key is a single ceremony behind an interactive Access session and
   emits a `webauthn.first_key_registered` audit log.
3. If an operator attempts a Tier ≥ 1 send before enrolling, the composer surfaces
   "No passkey enrolled. Add one in Settings → Passkeys, then send again."
4. Adding a 2nd+ key requires a fresh assertion from an existing key (a Tier-2
   step-up), so a stolen warm session cannot silently enroll a new authenticator.

**Recovery is admin-mediated only.** There is no emailed reset link, no TOTP
fallback, and no self-serve reset — each would reintroduce the email/injection
threat or a phishable weakest link. Admin recovery tooling is tracked in #507.

---

## 4. Operator runbook: decommissioning the old step-up

Do these **after** confirming the new build is live and operators have enrolled:

1. **Confirm enrollment.** Ensure each operator who sends risky mail has at least
   one credential (watch for `webauthn.first_key_registered` audit logs).
2. **Delete the second Access application** (the one scoped to `/api/v1/confirm`)
   in the Cloudflare Access dashboard. It is no longer referenced by any code.
3. **Delete the `STEP_UP_AUD` secret:** `wrangler secret delete STEP_UP_AUD`.
4. The `/api/v1/confirm` route (GET relay + Access-JWT POST) has already been
   removed from the Worker, so no traffic reaches the old path.

AAGUID hardware-pinning (restricting to approved authenticator models) is
deliberately deferred so bring-up isn't blocked; it is tracked in #506.

---

## 5. Testing the step-up flow

### Locally

`wrangler dev` seeds a synthetic interactive Access identity, so the WebAuthn
routes are exercisable. Use a virtual authenticator (Chrome DevTools → WebAuthn)
to enroll and assert.

### Automated

- `tests/workers/webauthn-authenticate.test.ts` — the six authenticate cases
  (happy + wrong-user / replay / payload-mismatch / UV-absent / counter-regression)
  in real `workerd` with self-signed ES256 assertions.
- `tests/workers/webauthn-register.test.ts` — interactive gating, first-key audit,
  2nd-key existing-key requirement.
- `tests/workers/webauthn-store.test.ts` — D1 store incl. atomic challenge consume.
- `tests/frontend/step-up-confirm.test.ts`, `webauthn-enroll.test.ts`,
  `passkey-panel.test.tsx`, `compose-send-risk.test.tsx`,
  `email-panel-send-risk.test.tsx` — client relay, enrollment, and composer wiring.

### Replay protection

Replay the same `x-confirmation-token` on a second send → **401** (`jti` consumed).
Replay the same WebAuthn assertion → **401** (challenge consumed by `DELETE … RETURNING`).

---

## 6. First-key (TOFU) enrollment alert

The **first** passkey a `sub` enrolls is the highest-risk moment in the whole
step-up: whoever lands that first credential can thereafter mint confirm tokens
for that identity's risky sends. There is no prior key to step up against, so the
first enrollment is trust-on-first-use. To make a surreptitious first-key
registration *actively* detectable — not just retrospectively greppable —
`register/verify` does two things on the first key only:

1. **Audit line (always).** Emits the structured
   `webauthn.first_key_registered` log (`sub`, `email`, `credentialId`,
   `aaguid`) for retrospective search. This is unconditional.
2. **Operator notification (when configured).** If the optional
   `SECURITY_ALERT_WEBHOOK_URL` secret is set, POSTs that same audit payload to
   the webhook as `application/json`, so the event reaches a pager / SOC channel
   in real time.

```bash
wrangler secret put SECURITY_ALERT_WEBHOOK_URL
# e.g. a Slack/PagerDuty/Sentry inbound webhook, or your own collector
```

Example payload:

```json
{
  "event": "webauthn.first_key_registered",
  "sub": "a1b2c3d4-…",
  "email": "operator@example.com",
  "credentialId": "…",
  "aaguid": "00000000-0000-0000-0000-000000000000"
}
```

**Fire-and-forget by contract.** The notification is dispatched via
`ctx.waitUntil(...)` (see `workers/lib/security-alert.ts`) and every failure — a
down endpoint, a timeout (10 s cap), a non-2xx response, or a malformed URL — is
caught and logged, never propagated. Enrollment still returns
`{ verified: true }` and the credential is still stored even if the webhook
throws. Only **first-key** registrations notify; adding a 2nd+ key (which already
requires a fresh existing-key assertion) does not. When the secret is unset the
dispatch no-ops and only the audit line is emitted.

> This alert is the operator notification channel referenced by the rollout
> (§3) and decommissioning runbook (§4) "watch for `webauthn.first_key_registered`"
> steps — wire the webhook before broad enrollment so the first keys are seen live.

---

## 7. Admin recovery for lost authenticators (#507)

A user who loses **all** their step-up authenticators is locked out of every
Tier-2 send. The threat model (§invariants, #376 req #4) forbids any self-serve,
emailed, TOTP, or mailbox-reachable reset — each would reintroduce the exact
phishing/injection surface the step-up exists to eliminate. Recovery is
therefore **out-of-band and admin-mediated only**.

### Endpoint

```
POST /api/v1/webauthn/recover
{ "userSub": "<Access sub of the locked-out user>" }
```

Clears every credential registered to `userSub`. The user then re-enters the
**first-key (TOFU) enrollment** flow (§3) behind an interactive Access session —
`register/options` returns registration options directly (no `requiresStepUp`),
since they now have zero credentials.

### Authorization

The caller must be an **interactive** Access identity (email claim — never a
service token, the MCP server, or the agent) whose email is on the operator
allowlist:

```bash
wrangler secret put WEBAUTHN_ADMIN_EMAILS
# comma-separated, case-insensitive, e.g. "op@example.com, sec@example.com"
```

- **Unset/empty ⇒ fail closed:** no recovery is possible until an operator sets
  the allowlist. Admin authority is operator-only env, never teammate-editable
  settings.
- A non-admin teammate, or any non-interactive caller, is rejected with `403`.

### Audit

Every recovery emits a forensic audit line and dispatches the same out-of-band
security alert as a first-key enrollment (`SECURITY_ALERT_WEBHOOK_URL`, §6):

```json
{
  "event": "webauthn.credentials_recovered",
  "admin_sub": "…",
  "admin_email": "op@example.com",
  "target_sub": "a1b2c3d4-…",
  "removed": 2
}
```

---

## 8. AAGUID authenticator allowlist (#506)

By default (#376) enrollment accepts any platform passkey or roaming key —
deliberate at bring-up, so the operator could enroll their own first
authenticators. Once enrollment exists, an operator can pin enrollment to a set
of approved authenticator models to harden against weak/unknown/consumer
authenticators being registered as the high-risk-send step-up factor.

### Configuration

```jsonc
// wrangler.jsonc → vars
"WEBAUTHN_AAGUID_ALLOWLIST": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, 11111111-..."
```

- Comma-separated authenticator **AAGUIDs** (case-insensitive).
- **Empty/unset ⇒ allow all** — no behavior change from #376.
- Operator-configured via env, **not** teammate-editable settings.

### Enforcement

`register/verify` checks the AAGUID that `@simplewebauthn/server` already parsed
from the attestation (`registrationInfo.aaguid`) against the allowlist **before**
the credential is stored. A non-allowlisted AAGUID is rejected with `403` and an
audit line (`webauthn.aaguid_rejected`); nothing is persisted. There is no
hand-rolled attestation parsing and no MDS / certificate-chain validation —
AAGUID matching only.

---

## 9. Send requests from MCP clients (#790)

An MCP client can't do a step-up, so it can't send mail that needs one. It asks
instead, and a person decides.

1. **Ask.** `send_email` and `send_reply` store the exact message in the mailbox DO
   (`send_requests`, migration 38) and return `pending_approval`, a `requestId` and an
   `approvalUrl`. Nothing is sent. With "Full access" this covers every send the gate
   puts at Tier 1 or above. With "Read and draft" or "organize" it covers every send.
2. **Notify.** The mailbox's new-mail webhook gets one message with the mailbox, the
   To and Cc addresses and the link. It never has the subject, the body or Bcc. The bell in the app
   shows the count too. With `format: "json"` the payload is
   `{ event: "send_request", mailboxId, requestId, to, url }`.
   Each person can also turn on push notifications for a mailbox on their own devices, on
   the Send requests page or in the mailbox settings. On iPhone and iPad that needs the app on the
   Home Screen. A push shows the mailbox and the To and Cc addresses, encrypted for that
   device. It needs `RP_ORIGIN` and nothing else: the push key is made on first use
   (`org/web-push-vapid.json` in R2). A device stops after 90 days without its person
   opening the app on it, and when the mailbox ACL no longer lets them in. The same card has new mail
   notifications, for one mailbox or all of them. They cover mail that is still unread in
   the inbox after the deep scan, and show the sender's address and the subject. If the scan
   isn't done after 15 seconds, or the app wasn't opened on that device for 7 days, they only
   say that mail came.
3. **Decide**, at `/mailbox/:mailboxId/send-requests/:requestId`:
   - **Approve** runs the normal step-up on the stored message, then sends it.
   - **Deny** takes an optional reason, which the client can read.
   - **Edit as a draft** saves it to Drafts as agent-written and closes the request.
     Not offered with attachments, because the composer can't send them.
4. **Result.** `get_send_request` (read access) returns `pending`, `sending`, `sent`,
   `denied`, `edited`, `expired` or `failed`.

What the server enforces:

- **What you read is what goes out.** The stored HTML may hold only simple tags
  (`workers/lib/send-request-body.ts`). Images, style blocks, comments, hidden text and
  links that aren't plain `https`, `http` or `mailto` addresses are refused, so the page
  shows all of the message and every link.
- **Asking twice makes one request.** A repeat of a pending request, file contents
  included, returns the first one.
- **Only a person decides.** Approve, deny and edit need an interactive Access identity
  (an email claim) on top of the mailbox ACL. No MCP tool reaches them.
- **Always a step-up.** Approval needs a confirmation token at every tier, 0 included.
  The token is bound to the hash of the stored message.
- **Risk is checked again** at approval. If the tier went up, the answer is
  `401 confirmation_required` and the page shows the new reasons.
- **Sends at most once.** `pending → sending` is one conditional `UPDATE` in the DO, made
  before delivery. A send that fails or is interrupted is never retried.
- **Limits.** 10 new requests in 24 hours and 20 pending for each mailbox. A request
  expires after 72 hours. Its text is then dropped, as it is after any decision.
- **Audit.** The SENT row has `created_by = 'agent'`, and `send_risk.approval` records
  `requested_by`, `approved_by` and `approved_at`.

The agent-authored bump to Tier 2 doesn't apply here, so the typed recipient is asked for
only when another rule puts the message at Tier 2. The bump exists to make a person look
twice, and the approval page shows them the whole message.

---

## Cross-References

- **#790** — send requests from MCP clients (§9).

- **#376** — this work: app-layer WebAuthn step-up replacing the Access-JWT step-up.
- **#364 / #287** — superseded same-hostname / separate-hostname Access approaches.
- **#506** — AAGUID hardware-pinning (§8, this work).
- **#507** — admin recovery tooling (§7).
- `workers/routes/webauthn.ts` — authenticate + register endpoints.
- `workers/lib/webauthn-store.ts` — D1 credential + challenge store.
- `workers/lib/confirm-token.ts` — one-shot token contract (unchanged).
