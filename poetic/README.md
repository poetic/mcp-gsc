# Poetic deployment of mcp-gsc

This folder runs the upstream Search Console MCP server behind Google sign-in
so it can be added to Claude as an organization custom connector. Only
verified `@poetic.io` Google Workspace accounts can sign in.

Everything Poetic-specific lives in `poetic/`. **No upstream file is
modified**, so merges from the `official` remote (AminForou/mcp-gsc) don't
conflict.

## How it works

```
Claude ──HTTPS──▶ poetic/app.py  (Render web service "gsc-mcp")
                   │  /register /authorize /token /revoke  ← MCP OAuth 2.1
                   │  /oauth/callback ◀── Google sign-in (openid email)
                   │  /mcp  → requires a token this server issued
                   ▼
                gsc_server.mcp (upstream, imported unchanged)
                   │  shared service account (GSC_CREDENTIALS)
                   ▼
                Google Search Console API

Sessions ──▶ Render Key Value "gsc-mcp-sessions" (encrypted, private network)
```

- **Who can sign in.** The ID token must show a verified email ending in an
  allowed domain *and* a matching Workspace `hd` claim. Personal Gmail and
  other companies' accounts are refused.
- **What they can see.** Everyone shares the service account's access: every
  Search Console property it has been added to.
- **Adding properties.** Every 5 minutes the server adds any property the
  service account is a verified owner of to its Search Console list (see
  [Adding a property](#adding-a-property)). It never removes anything.
- **Offboarding.** On every hourly token refresh, the server checks that
  Google still accepts the user's sign-in. Disabling someone in Google
  Workspace cuts off their access within about an hour. Only Google's
  `invalid_grant` answer signs someone out; if Google is down, rate limiting,
  or rejects this server's client secret, refreshes fail with a retryable
  error and sessions are kept (a bad secret is logged as an error).
- **Disconnecting** a client (token revocation) ends that MCP session only.
  The user's Google grant is left alone, so their other sessions keep
  working.
- **Sessions survive redeploys.** Tokens and connector registrations live in
  Key Value, encrypted with `POETIC_TOKEN_ENCRYPTION_KEY`. Keys are hashes of
  the tokens, never the tokens themselves.
- **Transport.** Streamable HTTP at `/mcp` (stateless). Upstream's own
  stdio/SSE `main()` is not used. Upstream's `reauthenticate` tool is hidden,
  because a browser login can't run on a server.

## Files

| File | Purpose |
|---|---|
| `app.py` | Entrypoint (`python -m poetic.app`): wraps upstream `mcp`, adds OAuth routes, rate limits, `/healthz` |
| `oauth_provider.py` | MCP OAuth authorization server backed by Key Value |
| `google_identity.py` | Google sign-in, domain check, refresh check |
| `store.py` | Encrypted, TTL'd session storage |
| `property_sync.py` | Adds properties the service account has been made an owner of |
| `config.py` | Environment variables (fails closed) |
| `Dockerfile` | Image build. Run from the repo root: `docker build -f poetic/Dockerfile .` |
| `render.yaml` | Render Blueprint: web service plus Key Value |
| `tests/` | `python -m pytest poetic/tests` (no credentials needed) |

## First deployment

### 1. Google Cloud
1. **APIs.** In the project that owns the service account, enable the
   *Google Search Console API* and the *Site Verification API* (used by the
   property sync).
2. **Service account.** Create one and add a JSON key. In Search Console,
   open *Settings → Users and permissions* and add the service account's
   email to **every property** the team should query. *Restricted* is enough
   for read-only.
3. **OAuth client for sign-in.** Create a new *Web application* client for
   this server, in the same project as the Google Analytics MCP if you like.
   Don't reuse the GA MCP's client: Google tracks grants per user *per
   client*, so a shared client lets one server's sign-ins and revocations
   affect the other's sessions.
   - The consent screen must be **Internal**.
   - Data Access: `openid` and `.../auth/userinfo.email` (both non-sensitive).

### 2. Render Blueprint
1. In Render, go to **New → Blueprint**, pick `poetic/mcp-gsc`, branch
   `main`, and set **Blueprint Path** to `poetic/render.yaml`.
2. Change `region` in `render.yaml` first if you want something other than
   `oregon`. It can't be changed after creation, and both resources must
   share it.
3. Fill in the values Render prompts for:
   - `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET`
   - `GSC_CREDENTIALS`: paste the whole service-account JSON key.
4. Click **Apply**. Render creates `gsc-mcp` (Starter web service) and
   `gsc-mcp-sessions` (Key Value 256 MB), and generates
   `POETIC_TOKEN_ENCRYPTION_KEY`.

### 3. Point Google at the service
Copy the service URL (e.g. `https://gsc-mcp.onrender.com`). Add
`https://<service-url>/oauth/callback` to the OAuth client's **Authorized
redirect URIs**. Google can take a few minutes to apply it.

### 4. Check it
```
curl https://<service-url>/healthz                                 # {"status":"ok"}
curl https://<service-url>/.well-known/oauth-authorization-server  # issuer = your URL
```
Then connect from Claude Code:
`claude mcp add --transport http gsc https://<service-url>/mcp`
Run `/mcp` to sign in, then ask it to "list my Search Console properties".

### 5. Add it for the organization
An Owner adds it in Claude, the same way as the Google Analytics connector:
- *Organization settings → Connectors → Add → Custom → Web*
- URL `https://<service-url>/mcp`
- Sign-in method **OAuth**, OAuth client **Automatic registration (DCR)**
- Client ID / secret left blank

A registration nobody has signed in through expires after 7 days. Once
someone signs in through it, it stays as long as it's used. If members ever
get a "Client ID not found" error at sign-in, remove and re-add the connector.

## Environment variables

| Variable | Required | Default | Notes |
|---|---|---|---|
| `GOOGLE_OAUTH_CLIENT_ID` | yes | | Web OAuth client used for sign-in |
| `GOOGLE_OAUTH_CLIENT_SECRET` | yes | | |
| `POETIC_ALLOWED_EMAIL_DOMAINS` | yes | | Comma-separated, e.g. `poetic.io` |
| `POETIC_KV_URL` | yes | | Set by the Blueprint from the Key Value instance |
| `POETIC_TOKEN_ENCRYPTION_KEY` | yes | | At least 32 characters. Generated by the Blueprint. Changing it signs everyone out and forgets connector registrations, so the org connector must be re-added |
| `POETIC_ISSUER_URL` | no | `RENDER_EXTERNAL_URL` | Set only for a custom domain. If you do, also add that domain's `/oauth/callback` to Google |
| `POETIC_ALLOWED_REDIRECT_URIS` | no | *(none)* | Exact hosted callback URLs allowed in addition to loopback. claude.ai/claude.com callbacks are set in the Blueprint. Loopback (`http://localhost:<port>/...`, used by Claude Code and other CLIs) is always allowed |
| `POETIC_REFRESH_TOKEN_TTL_DAYS` | no | `30` | An idle user must sign in again after this long |
| `POETIC_PROPERTY_SYNC_MINUTES` | no | `5` | How often to add newly owned properties. `0` turns it off |
| `PORT` | no | `10000` | Set by Render |
| `FORWARDED_ALLOW_IPS` | no | `127.0.0.1,::1` | uvicorn setting. Leave unset: rate limits then apply to everyone together, which is fine for a company-sized team. `*` would make them per client IP, but clients could spoof the IP to dodge them |
| `GSC_CREDENTIALS` | yes, in practice | | Upstream: service-account JSON |
| `GSC_SKIP_OAUTH` | | `true` | Upstream. Keep `true` |
| `GSC_ALLOW_WRITE` / `GSC_ALLOW_DESTRUCTIVE` | | `false` | Upstream write tools. Everyone who signs in can use them |
| `GSC_DATA_STATE` | | `all` | Upstream: `all` or `final` |

Cost at the Blueprint's plans: Starter web service plus Key Value 256 MB.

Rate limits (per minute unless noted): `/register` 20 per IP and 500 per
hour in total, `/authorize` 300, `/token` 3000, `/revoke` 300,
`/oauth/callback` 300. Only successful requests count, so junk requests can't
lock anyone out. Behind Render's proxy the per-IP limits effectively apply to
everyone together (see `FORWARDED_ALLOW_IPS`). The total cap on `/register`
stops junk registrations from filling Key Value.

Known limit: because the per-IP limits are effectively shared, an outsider
who registers a client and floods `/authorize` or `/register` can block *new*
sign-ins (for a minute, or up to an hour for `/register`). Existing sessions
keep working, and nobody gains access. If it ever happens, set
`FORWARDED_ALLOW_IPS` to Render's proxy address range so limits apply per
real client IP.

## Adding a property

Normally: Search Console → *Settings → Users and permissions → Add user*,
service account email, **Restricted**.

Service accounts created after about April 2026 are rejected there ("email
not found", a Google bug). Workaround:
1. A verified owner of the property adds the service account to the
   property's owner list with the Site Verification API. The
   `gsc-add-property` Claude skill does this with a browser sign-in.
2. Within `POETIC_PROPERTY_SYNC_MINUTES` the server sees it is a verified
   owner and adds the property to its own Search Console list
   (`sites.add`). Without this step the property stays invisible.

The service account ends up an **Owner**, not Restricted. Users still can't
change anything unless `GSC_ALLOW_WRITE` / `GSC_ALLOW_DESTRUCTIVE` are on,
but the key in `GSC_CREDENTIALS` now carries owner access: keep it only in
Render.

The sync logs `Added Search Console property ...` for each property it adds,
and a warning each round if it can't run (for example, the Site Verification
API is disabled).

## Pulling updates from upstream (review required)

`main` auto-deploys to Render on every commit, so **upstream changes are
reviewed on a branch and merged by pull request, never straight into
`main`.**

```bash
git fetch official
git log --oneline main..official/main            # what's new
git diff main...official/main --stat
git switch -c upstream-sync-$(date +%Y%m%d)
git merge official/main                          # no conflicts expected: poetic/ is ours
python -m pytest poetic/tests test_gsc_server.py
docker build -f poetic/Dockerfile .              # fails if uv.lock doesn't match pyproject.toml
git push -u origin HEAD                          # open a PR into main
```

The image installs upstream's dependencies exactly as pinned in `uv.lock`
(`uv sync --locked`), so a deploy never picks up a new `mcp` SDK by surprise.
If upstream changed `pyproject.toml` without updating `uv.lock`, run `uv lock`
on the sync branch and review the version changes. The wrapper's own extras are
pinned in `poetic/requirements.txt`.

Check before approving the PR:
- **New or changed tools.** Anything that writes to Search Console should sit
  behind `GSC_ALLOW_WRITE` / `GSC_ALLOW_DESTRUCTIVE`. Every signed-in user
  shares the service account.
- **Changes to what the wrapper imports.** It relies on `gsc_server.py`
  exposing a FastMCP object named `mcp`. `test_wraps_real_upstream_server`
  fails if that breaks.
- **Dependency changes in `pyproject.toml`.** In particular, a move to `mcp`
  SDK 2.x would need the wrapper updated, because it uses the SDK's auth
  modules.
- **New credential handling, env vars, network calls, or file writes** in
  `gsc_server.py`.
- **New upstream tools that can't work headless**, like `reauthenticate`. Add
  them to `_UNSUPPORTED_UPSTREAM_TOOLS` in `app.py`.

Merging the PR deploys it. Sessions are in Key Value, so nobody is signed out.

## Local development

```bash
uv sync --locked                                  # same versions as the image
uv pip install -r poetic/requirements.txt fakeredis pytest anyio
uv run --no-sync python -m pytest poetic/tests -v
```
To run the server locally you need a Redis-compatible store and
`POETIC_ISSUER_URL=http://localhost:10000`. Plain `http` is accepted only for
localhost.
