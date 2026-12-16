# Bundled inbound inspection

The application embeds official Go modules `github.com/corazawaf/coraza/v3`
v3.8.1 and `github.com/corazawaf/coraza-coreruleset/crs/v4` v4.31.0.
The latter bundles unmodified OWASP CRS v4.31.0. The separate official
`github.com/corazawaf/coraza-coreruleset/coraza/v3` v3.8.1 supplies the
recommended configuration, including argument-limit and URI parse guards.
These versions include the upstream security releases described in
[Coraza releases](https://github.com/corazawaf/coraza/releases) and
[CRS releases](https://github.com/coreruleset/coreruleset/releases).
No runtime rule download, feed, or arbitrary
policy SecLang is supported. See the [official integration guide](https://www.coraza.io/docs/tutorials/coreruleset/)
and [bundle source](https://github.com/corazawaf/coraza-coreruleset/tree/crs/v4.31.0).

The Rules tab lists all 645 IDs from the pinned Coraza and CRS files, including
SQL injection, cross-site scripting, file inclusion and command injection detectors.
A production site also lists seven Gate traffic controls and its sensitivity
setting, for 653 entries before local exceptions in the Go adapters. The native build adds
five internal request and traffic-control entries. Each row identifies the source,
description and effective status for the selected site. Internal controls and
response-phase rules are identified separately. Gate inspects inbound HTTP
traffic only. The embedded and standalone Go adapters use the selected
sensitivity for both detection and blocking. Native Nginx evaluates inbound
rules through PL4 and uses the selected sensitivity for the blocking score.

The Go adapters disable audit and debug logs. The native Nginx build uses a
custom audit writer that sends only generated request IDs and numeric rule IDs
to a local socket. Exportable events contain numeric rule
IDs, decisions, fixed route labels and request IDs. Detect-only records matches
and forwards the request. In enforce, a blocking decision from Coraza returns
403. Transport and inspection failures reject in either mode.

Exceptions match one exact escaped path and method. Each exception removes
one existing inbound scoring detection for that transaction. One compiled
ruleset serves a policy; trusted fixed numeric controls select exclusions
after the Go adapter matches the exact path/method. Caller supplied internal
scope headers are removed before inspection and forwarding and cannot select exclusions.
Only rules 911000–944999 with an inbound anomaly scoring action and no
control/skip action qualify. CRS initialization, paranoia flow control,
score thresholds and blocking evaluation remain active. Values supplied in
policy documents enter generated rule text only as validated numeric IDs and
the chosen sensitivity level (1–4). Turning off an eligible detector in the
catalog removes it for the whole selected site. Use an exact exception to
keep that detector active on the site's other routes.
Percent-encoded paths do not inherit a plain-path exception.

In the Go adapters, requests default to a 1 MiB limit, are buffered in memory and replayed byte
for byte. A five-second read deadline is mandatory for a nonempty body;
ResponseWriter wrappers must implement `Unwrap` or expose deadlines.
Unsupported deadlines reject with 503. Hosts should also set server header,
read, write and idle timeouts and MaxHeaderBytes. At most eight concurrent
requests per active policy enter inspection; excess requests receive 503.
Slots and Coraza transaction buffers are released before the backend runs.
The gateway generates a random request ID, ignores caller supplied IDs, and
forwards the ID in `X-Request-ID`; events and response headers share that ID.
CONNECT, unsupported upgrades, unsupported content codings and trailers are rejected.
Only HTTP/1.x and HTTP/2 requests are supported. Raw URL and body forwarding
are preserved. No application response is buffered.

The native Nginx adapters enforce a 1 MiB default with site and route overrides. The connector,
timeouts and fixed-upstream profile are described in the [native deployment guide](nginx-native.md).

`OpenDemo` additionally enables the harmless exact header
`X-AegrailGate-Demo: marker` as rule 100001. Production `Open` never loads
this fixture rule and cannot exempt it. Use only loopback demo fixtures.

# Manual updates and licenses

Review official Coraza/CRS release notes, choose explicit compatible module
tags, run `go get` for those tags, review `go.mod` and `go.sum`, and run the
project's tests and module checksum verification. Compare the bundle's
`version.go` for the embedded CRS/config versions and review exclusion
eligibility when rules change. Never edit module-cache or bundled rule files.
No updates are applied automatically.

For example, to reproduce the current module selection outside a local multi-module workspace:

```powershell
$env:GOWORK = 'off'
go get github.com/corazawaf/coraza/v3@v3.8.1 github.com/corazawaf/coraza-coreruleset/coraza/v3@v3.8.1 github.com/corazawaf/coraza-coreruleset/crs/v4@v4.31.0
go mod tidy
go mod verify
go test ./...
go vet ./...
govulncheck ./...
```

For an upgrade, replace the pins with the reviewed release tuple and check all changes to the recommended configuration, bundled detectors and license files. Refresh the shipped third-party notices against the linked module versions. Run the local PressProut fixture and the gateway marker demonstration before replacing the binary. Retain the previous binary and a matching state-file backup for a binary rollback.

All three components use Apache-2.0. Their complete license texts and an
origin/attribution NOTICE are in `licenses/`. The pinned archives contain no
separate upstream NOTICE file. The standalone Docker image includes this
directory at `/usr/share/licenses/aegrail-gate/`; distributors must preserve
the applicable licenses and notices with their binaries/images.


