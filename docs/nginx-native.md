# Native Nginx adapter

Nginx receives the public request, inspects it through its in-process Coraza module, and proxies permitted requests directly to one fixed backend. The `aegrail-nginx` helper manages policy, the private operator panel, traffic counters, and worker reloads. A private Unix socket connects the worker to the helper for rate, login, recovery, IP/CIDR and WordPress probe decisions. The existing Nginx Proxy Manager example continues to use the standalone Gate gateway.

```mermaid
flowchart LR
    Client["demo.test on loopback port 8089"] --> Worker["Nginx worker with Coraza and CRS"]
    Worker -->|Permitted requests| Backend["Mock on the internal Docker network"]
    Worker <-->|Unix sockets| Helper["Gate policy and traffic controls"]
    Operator["Private operator tunnel on loopback port 9092"] --> Helper
    Helper --> State["Local revision history"]
```

## Start the local demo

Use Go 1.27.5 and a local Docker context running Linux containers. From the Gate checkout, set `AEGRAIL_GATE_ADMIN_TOKEN_FILE` to the absolute path of a private file containing a random token of at least 32 characters. The file must be readable by UID 10001 in the container. On Linux, if granting read access through file permissions, keep the file in a directory accessible only to your host account. Docker Compose mounts the file as a secret. The panel uses the built-in local `admin` account, with the token as its password.

```powershell
docker compose -p aegrail-gate-native-smoke -f examples/nginx-native/compose.yaml up --build -d
curl.exe --noproxy "*" --resolve demo.test:8089:127.0.0.1 http://demo.test:8089/
```

The only published port is the public demo at `127.0.0.1:8089`. In a separate terminal, start the operator tunnel.

```powershell
$nativeContainer = docker compose -p aegrail-gate-native-smoke -f examples/nginx-native/compose.yaml ps -q aegrail-gate
go run ./cmd/aegrail-nginx admin-tunnel -container $nativeContainer
```

Open the [private operator panel](http://[::1]:9092/) and sign in as `admin`. Use the exact tunnel origin for policy changes. The helper's admin listener is on `127.0.0.1:9090` inside the container. Nginx's separate worker-confirmation listener is on container loopback port `8081`.

## Apply and restore a policy

1. With a fresh state volume, the **Overview** shows detect-only. Send the harmless demo marker using the command below. The request should return 200 and reach the mock, and **Rule events** should show rule `100001`.
2. Select **Enforce**, then **Validate** and **Apply policy**. The native helper stages the candidate, checks the full Nginx configuration, reloads the master, and confirms which revision the surviving worker serves. Repeat the marker request. Expect 403 and no corresponding backend request.
3. Open **Policy history** and select **Restore revision** for the preceding detect-only policy. The restore appends a new revision. Repeat the marker request and expect 200.

```powershell
curl.exe -i --noproxy "*" --resolve demo.test:8089:127.0.0.1 -H "X-AegrailGate-Demo: marker" http://demo.test:8089/
```

To run the disposable smoke sequence, use the demo's initial detect-only policy and default traffic thresholds, then run `go run ./examples/nginx-native` from the checkout with the token-file environment variable set. It checks the marker against the mock's request counter, verifies the forwarded body bytes, and temporarily lowers the rate, failed-login and 404 thresholds to exercise blocking and unblocking. It then restores the demo settings. Stop the tunnel with Ctrl+C. Stop the stack while preserving policy history with `docker compose -p aegrail-gate-native-smoke -f examples/nginx-native/compose.yaml stop`.

### Scoring and traffic controls

The native worker evaluates the applicable inbound CRS rules through **detection PL4**. In enforce, the policy's **CRS sensitivity** chooses the blocking paranoia level, which defaults to PL1. Higher-level matches can appear in Rule events without contributing to the PL1 block score. Detect-only retains matches and allows ordinary detector and traffic-control hits through. Request parsing guards, body limits and local guard availability still apply in detect-only; flattened argument limits (`SecArgumentsLimit`) default to 65,536 (overridable via `protection.max_arguments` up to 1,000,000), and argument-limit rules `200004`–`200005` audit and pass in detect-only and can be disabled or excluded per-route. Response bodies are outside inspection.

Both native adapters enforce `protection.max_body_bytes` (default 1 MiB) and the first matching `route_body_limits` override, up to 16 MiB. Routes match the decoded, normalized path without the query. Prefix matches stop at segment boundaries. A declared or streamed body over the selected limit returns 413. Set an explicit route limit for larger uploads. The dedicated worker sets its Nginx ceiling to the largest permitted body. An independently configured Nginx limit can still reject smaller uploads.

To see the difference using a benign fixture, send `X-Format: Hello!` on a clean GET. The stricter header character detector `920274` can appear in the event list while the request returns 200 in enforce at PL1. Raising the blocking level to PL4 lets that match contribute to a 403. Restore the preceding policy after the comparison. Exact exceptions apply to one eligible rule, one method and one literal path. The request query does not change the scope of an exact exception.

Static IP/CIDR blocks and WordPress probes return 403 in enforce. The helper applies the existing Gate request and 404 limits, crawler classification, failed-login thresholds, reset limits, allowlists and temporary lockouts. Counters and temporary locks survive a confirmed Nginx worker reload and clear when the helper restarts. The private traffic view uses request IDs and bounded, sanitized metadata to correlate matches. The helper uses the peer address supplied by Nginx.

### Native Nginx Proxy Manager

The `serve-npm` helper requires a loopback `-admin-listen` address (default `127.0.0.1:9090`), including when set through `AEGRAIL_GATE_ADMIN_LISTEN`. Use the [operator tunnel or a local TLS proxy](gateway.md) for remote administration. IP feeds require the final HTTPS endpoint.

NPM discovers literal hostnames up to 253 characters with labels up to 63 characters. Check the new site's policy after discovery. New sites start in detect-only. Unlisted hosts use `default`. In the native NPM adapter, upgrades return 415 unless the selected policy permits WebSockets with `allow_websockets` and the request has one `Upgrade: websocket` value. The dedicated native proxy continues to reject upgrades.

In both detect-only and enforce, NPM returns 503 on guard overload, invalid replies or unavailable IPC. If a worker loses backend feedback it stops admitting protected requests. The helper requests a graceful Nginx reload and limits recovery attempts to one per five seconds. If the reload fails, correct the Nginx error and replace the affected workers. Explicitly bypassed hosts skip Gate admission.

## Supported deployment

To retain paths and selected query values in the operator's Live Traffic table, add `--request-history-dir /var/lib/aegrail-gate/request-history` to the helper's `serve` command. Use the private state volume and the normal authenticated operator listener for production. The DevHelper profile opts in locally. [Request history and redaction](protection.md#private-request-history)

The checked-in image builds Nginx, the matching dynamic Coraza connector, libcoraza and the helper together for Linux. By default it runs `aegrail-nginx serve -site localhost`, which starts Nginx only after preparing the active policy. Supply a readable admin token file and a writable state volume. The default profile serves `Host: localhost` on container port 8080 and forwards permitted requests to a backend at `127.0.0.1:18080` in its own network namespace. For a backend outside that namespace or a different host name, mount a replacement `protected-site.conf` at `/etc/nginx/protected-site.conf` with the expected host and one fixed backend address. The Compose demo uses this same mechanism to select the mock. Keep the helper as the sole owner of the native Nginx master and generated rules. Back up the complete private policy file before changing the deployment or upgrading. The bundled module targets the Nginx binary built in the same image. An installed NPM, OpenResty or system Nginx requires its own compatible build and verification. [Image build](../native/nginx/Dockerfile) · [Shared Nginx configuration](../native/nginx/nginx.conf) · [Default site](../native/nginx/protected-site.conf)

- The separate NPM demo pins Nginx Proxy Manager 2.14.0, whose `nginx -v` reports OpenResty 1.27.1.2. That image uses the standalone gateway. Installing a native module in it would require a build and staging test against that exact OpenResty binary. [NPM example](../examples/compose.yaml)
- Use one worker, one protected virtual host and one fixed proxy backend. Keep the private worker-confirmation route and loopback operator tunnel private. Leave the default server closed to unknown hosts.
- Keep the origin status supplied by Nginx. The protected proxy location hides any origin-supplied `X-Aegrail-Origin-Status` and the worker generates it from `$upstream_status`. The helper counts response-based activity using a single terminal backend status in this topology. Keep retries, caching, error interception and local content rewrites outside the protected server profile.
- The profile allows 5 seconds for request headers and 15 seconds between request body reads. It allows 3 seconds to connect to the backend, 15 seconds between writes to the backend and 30 seconds between backend reads or writes to the client. These interval timeouts do not impose a total transfer deadline. Nginx closes idle keep-alive connections after 30 seconds and does not retry the backend.
- The worker waits synchronously up to 100 ms per local guard exchange. Admission fails with 503 if the helper is unavailable or its reply is invalid. If a response feedback exchange fails, that response was already sent. The affected worker rejects later admission until replaced.
- Keep request-associated Nginx error logs suppressed and the access format limited to the sanitized fields in the example. The custom Coraza audit writer emits numeric rule IDs keyed by generated request ID. The guard uses the method, raw URI and User-Agent transiently over the local socket for classification. It retains counters and coarse classifications in memory.
- A failed activation restores and verifies the previous include. If the helper cannot confirm that generation, it stops native serving. For an operator rollback use the panel. For a corrupt state file, stop the owner and restore a complete known-good backup before restarting.

## Build provenance

The Dockerfile pins Nginx 1.30.9, the Coraza Nginx connector commit, libcoraza 1.8.1 and base image digests. The source archives have SHA-256 checksums. The helper exports the exact embedded Coraza v3.8.1 configuration and OWASP CRS v4.31.0 rules and data at image build time. The image includes the corresponding notices and licenses. [Native notices](../licenses/NATIVE-NGINX-NOTICE) · [Rule versions and update procedure](rules.md) · [Adapter decision](adr-nginx.md)
