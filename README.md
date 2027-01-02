# Aegrail Gate

A local, self-hosted inbound web application firewall for Go applications and HTTP reverse proxies. Every site starts in **detect-only**. The embedded PressProut adapter, standalone gateway and dedicated native Nginx image use Coraza v3.8.1, OWASP CRS v4.31.0, and the same policy format and operator panel. The rules ship with each build. Running the service requires no external account, subscription or rule service.

## Try the local demo

Use Go 1.27.5 and Docker Desktop in its local Linux context. From the Gate checkout:

```powershell
go test ./...
go vet ./...
go build ./...
```

**PressProut.** Place the Gate and Pressprout checkouts next to each other. From Gate, create the local Go workspace once if it is absent. To run a test installation initialized by the PressProut installer:

```powershell
if (!(Test-Path go.work)) { go work init . ../../pressprout/Pressprout }
$env:GOWORK = (Resolve-Path go.work).Path
Push-Location ../../pressprout/Pressprout
# Set the normal database settings for your disposable local installation.
go run -tags aegrailgate ./cmd/pressprout serve --aegrail-gate-state ../../aegrail/AegrailGate/state/pressprout.json --admin-origin http://desk.localhost:8080
Pop-Location
```

Sign in to the publishing desk as a site operator and open **Security → Aegrail Gate**. The compiled adapter wraps the publication host and the desk's login and password recovery submissions. The scoped management endpoint uses PressProut's session, operator permission and same-origin CSRF check. The extension registry exposes module features but has no site-wide HTTP wrapper. The adapter lives in the server composition code and is enabled by the build tag and state-file flag. See the sibling checkout's `docs/aegrail-gate.md` for the full integration and fixture. The local workspace is ignored by Git.

**Docker gateway.** Choose this topology for a site served through Nginx Proxy Manager. The example starts a separate loopback-only NPM instance, Gate and a mock backend on an isolated internal network. Set `AEGRAIL_GATE_ADMIN_TOKEN_FILE` to the full path of a private file containing a random admin token (32 or more characters). From Gate:

```powershell
docker compose -p aegrail-gate-smoke -f examples/compose.yaml up --build -d
curl.exe --noproxy "*" --resolve demo.test:8088:127.0.0.1 http://demo.test:8088/
```

The admin listener binds to loopback inside the container. In a second terminal, start the operator tunnel and open the [private control panel](http://[::1]:9090/). Authenticate as `admin` with the token.

```powershell
$gateContainer = docker compose -p aegrail-gate-smoke -f examples/compose.yaml ps -q aegrail-gate
go run ./cmd/aegrail-gate admin-tunnel -container $gateContainer
```

The example explicitly enables one harmless marker rule. Make this request in detect-only, apply enforce in the panel, repeat the request, then restore the preceding revision. The expected responses are 200, 403 and 200 respectively.

```powershell
curl.exe -i --noproxy "*" --resolve demo.test:8088:127.0.0.1 -H "X-AegrailGate-Demo: marker" http://demo.test:8088/
```

Stop the tunnel with Ctrl+C. To stop the Compose project, use the same project and file with `stop`. Keep the volume for the next start. The example forwards to the mock only. Give each deployment a dedicated policy file. [Gateway configuration, network diagram and failure behavior](docs/gateway.md)

**Native Nginx.** A dedicated Linux image runs Coraza inside the Nginx worker. The worker forwards permitted requests directly to the backend, and Gate manages the private panel, traffic controls and verified policy reloads. The local Compose demo runs separately on loopback port 8089. [Native Nginx build, demo and private panel](docs/nginx-native.md)

**DevHelper.** A separate workstation profile runs the DevHelper UI through Gate on loopback port 8787 and opens a passwordless management panel on IPv6 loopback port 9093. It includes harmless detection and blocking exercises. [DevHelper setup and rollback](examples/devhelper/README.md)

## Embed in another Go service

```go
store, err := gate.Open(statePath, []string{"publishing"})
if err != nil {
    return err
}
server.Handler = store.Middleware("publishing", applicationHandler)
```

Import `github.com/RCooLeR/AegrailGate` as `gate`. Bind the site ID from trusted application configuration before dispatch. The host server must set HTTP deadlines and header limits. Body-bearing requests require a response writer with read-deadline support. To mount the operator panel, wrap `store.Admin("publishing")` inside your application's authenticated operator route with CSRF protection; an empty scope on a privileged listener lists all configured sites.

An adapter that renders its own screens asks the same handler for JSON (`Accept: application/json`). The state lists each site in scope with its active revision, the revision history, the sanitized rule events and, for the operator only, the live traffic and active temporary blocks the panel shows. A JSON change (`Content-Type: application/json`) carries the site ID, the expected revision and an action: `validate`, `apply` or `rollback` with a complete policy, or `unblock-temporary` with an `ip`. It answers with the new state, or with a plain-text error and 409, 422 or 503.

## Policy changes and recovery

The operator panel includes a recommended Go-site profile. Select **Enable recommended protection** on a fresh site to enforce it. All signatures, the PressProut login and reset paths, rate thresholds and WordPress probe checks are supplied locally. No rule IDs or regular expressions are needed for initial setup.

| Panel area | Operator controls |
|---|---|
| Overview | Site, current mode and revision, protection preset, CRS sensitivity, deployment settings and limits. |
| Rules | Search by description or ID, filter by category or status, inspect the rule source, and switch individual eligible inbound detectors on or off. The inventory distinguishes active, observation-only, higher-sensitivity, infrastructure and response-phase rules. |
| IP access and exceptions | Block an IP or CIDR, allow a trusted client past rate and login throttles, or exclude one detector on an exact method and path. A manual block takes precedence. Allowlisted clients still undergo body checks, CRS inspection and enabled platform checks. |
| Rate limiting | Set per-IP request and 404 limits, stricter limits for self-identified crawlers, and exact 404 exemptions. A crawler claim never grants a higher allowance. |
| Brute force protection | Configure failed login and recovery attempt thresholds, counting window, lockout duration and the exact POST endpoints. Failed logins count application responses of 401 or 403. |
| Live traffic | Shows completed requests and matched rule IDs. With private request history enabled, each row also shows the retained HTTP path and query. Expand its query fields to read decoded values, or filter for a request ID or path. |
| Rule events | Open a flagged request ID from Live traffic to see its matching rules. Select a rule ID to read its entry in the catalog. |
| History | Review accepted revisions and restore the previous policy. |

The Go preset uses 1,200 requests or 60 missing pages per IP per minute with a 1-minute traffic cooldown. For self-identified crawlers it uses 120 requests or 10 missing pages per minute (optional reverse-DNS verification lifts verified search crawlers to the general limits). Five failed logins or five password recovery submissions in ten minutes create a 30-minute temporary lock. These settings apply independently per site. A fresh site's detect-only mode records would-be interventions. Enforce rejects manual IP blocks and WordPress probes with 403 and throttled clients with 429. The table of transport failures below applies in both modes. [Traffic protection settings and defaults](docs/protection.md)

1. Select a site and check its active revision. In detect-only, inspect events and correlate the generated request ID with the request to the application. A route label describes the inspection scope. It never contains a path from a visitor.
2. Set the mode and, if needed, add one detector ID, one literal path and one HTTP method per exception. **Validate** compiles the candidate with the pinned rules. **Apply policy** validates again, saves the revision using a temporary file and rename, then publishes the compiled engine to new requests. In-flight requests finish with their original revision. A stale edit receives HTTP 409.
3. To undo the last activation, choose **Restore revision** in history. Gate recompiles the preceding valid policy and records the restoration as a new active revision. An invalid candidate or failed write leaves the current revision in service. A corrupt state file causes startup to fail. Stop the owner and restore a private backup of the complete state file before restarting.

The v2 policy adds sensitivity, per-rule switches and traffic controls. The admin write envelope includes the site ID, expected revision and action. A v1 state file is upgraded atomically on startup. Each site retains its mode and exceptions and gets an explicit upgrade revision. Rolling back that revision restores the original CRS-only policy, including after a restart. Preserve a copy of the original state file alongside the previous binary for a software downgrade. [Current policy schema](schema/policy-v2.json) · [Legacy schema](schema/policy-v1.json) · [Rule provenance and manual updates](docs/rules.md)

```json
{"schema_version":2,"mode":"detect-only","paranoia_level":1,"exceptions":[]}
```

Use a single writer per file and keep it outside the public document root. The file stores up to 16 accepted revisions per site for up to 32 configured sites. The configured site-ID set must match an existing file. Back up the file before changing the deployment's site set. Events stay in memory for at most 24 hours, capped at 256 per site, and disappear on restart. They contain only UTC time, site ID, coarse route label, numeric rule ID, action and generated request ID. Rule events exclude raw targets, query values, matched text, headers and bodies. Applications and proxies that supply their own access logs control their own retention.

Live Traffic shows up to 512 completed requests per site for up to 24 hours. By default these rows are held in memory with a coarse route label, client IP, method, classification, status and decision. A site can opt into private, durable request history to display its redacted path and selected query values in the same table. DevHelper enables this in its local Compose profile. The recorded target is relative to the site. Temporary counters and lockouts use at most 4096 client entries per site and reset on restart. Manual IP entries and policy revisions persist. Unknown hosts rejected before site selection have no site history. [Enable and inspect private request history](docs/protection.md#private-request-history)

## What the tests exercise

The Go suite uses local HTTP servers and a fixed, harmless demo header. `OpenDemo` enables one additional rule for isolated fixtures and the explicitly marked Docker demo. Tests demonstrate the backend call in detect-only, its absence after an enforce match, exact exceptions, signed raw webhook bodies, JSON and multipart, body limits and a slow read, site isolation, safe event contents and rollback across restart. Ordinary application startup uses `Open` and loads the production rule bundle.

Use `go test -run TestSitePolicyActivationAndRecovery -v .` to reproduce the marker demonstration. The tagged PressProut fixture also exercises a real published page, operator login, the desk, CSRF and authorization using a disposable local PostgreSQL instance. To change the rule versions, follow the manual update procedure before rebuilding. [Rules and licenses](docs/rules.md)

| Inbound condition | Result before the application |
|---|---|
| Detector match reaching a blocking decision | Forward and record in detect-only. Record and return 403 in enforce. |
| Declared or streamed body over the site or route limit (1 MiB by default) | 413 in both modes. |
| Malformed or unreadable body, including a body read timeout | 400 in both modes. |
| Unsupported content coding, trailers or HTTP upgrade | 415 in the middleware. The gateway also rejects CONNECT at dispatch. |
| Inspection capacity exhausted or body read deadline unavailable | 503 in both modes. |
| Upstream connection or deadline failure | 502 before response headers. An interrupted response after headers ends the stream. |

### Traffic intended for WordPress

The Go preset recognizes requests for WordPress login, admin, REST, XML-RPC and content endpoints, including common probes nested beneath ordinary page paths. In enforce it rejects those requests before the Go application, even if no generic CRS detector fires. Operators can disable this control for an upstream that actually serves WordPress. Gate's catalog identifies the pinned rules it executes. Wordfence separately distributes WordPress-specific plugin and theme signatures through its Threat Defense Feed. Password-strength policy and account permissions belong to the identity provider. [Wordfence plugin](https://wordpress.org/plugins/wordfence/) · [Wordfence rule distribution](https://www.wordfence.com/security/)

## Aegrail Hub integration

Gate works standalone with no Hub dependency, and provides two opt-in integration contracts when paired with [Aegrail](../Aegrail/README.md):

- **Sanitized JSONL event sink (`aegrail.gate.event.v1`):** `Store.EnableEventSink` (enabled by default in the Nginx Proxy Manager helper at `/var/log/aegrail-gate/events.jsonl`) emits sanitized `waf.detected`, `waf.blocked`, `waf.rejected`, and `waf.lockout` rows without headers, cookies, or bodies. Files rotate to `<path>.1` at 16 MiB while preserving the active file if rename fails. Configure the Aegrail Agent's `gate_events` section with `path` and per-site `site_id` to tail both active and rotated `.1` generations.
- **IP policy feed (`aegrail.gate.ip_feed.v1`)** applies synced block and allow lists to every site's traffic guard without changing policy revisions. Set `ip_feed_url` in the gateway or `-ip-feed-url` on the native helper to the final HTTPS URL of `/api/v1/integrations/gate/ip-policies`. Gate rejects HTTP and redirects. Use `AEGRAIL_GATE_IP_FEED_TOKEN` for bearer authentication and `AEGRAIL_GATE_IP_FEED_HMAC_SECRET` to require a valid `X-Aegrail-Signature`. Failed refreshes leave the last accepted snapshot in memory.
- **Verification:** To confirm end-to-end delivery for a named site, trigger the demo marker in detect-only mode, verify a `waf.detected` row with that `site_id` appears in `events.jsonl` and increments `aegrail_gate_sink_events_written_total`, and confirm it arrives in the Aegrail Hub's Live Traffic view. [Native adapter decision](docs/adr-nginx.md)
