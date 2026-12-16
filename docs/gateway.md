# Standalone gateway

The executable uses the same Go `gate.Store`, Coraza engine and admin handler as an embedded
application. Host routing is a static startup allowlist. Requests cannot choose an upstream.
Unknown hosts, absolute-form proxy requests, CONNECT and the `/_aegrail-gate` namespace receive 404.
The public listener has no admin routes.

```mermaid
flowchart LR
  Browser -->|demo.test| NPM[Nginx Proxy Manager]
  NPM -->|front network :8080| Gate[AegrailGate]
  Gate -->|internal backend network| Mock[Mock HTTP backend]
  Operator -->|host loopback :9090| Admin[Private admin listener]
  Admin --> Gate
  Gate --> State[(Persistent policy state)]
```

## Local build

Use Go 1.27.5 or newer:

```sh
go build ./cmd/aegrail-gate
```

Copy `examples/gateway.json` to your configuration location. Outside Docker, set `listen` to
`127.0.0.1:8080`, `admin_listen` to `127.0.0.1:9090`, and `state_path` to a writable persistent
file. Remove `admin_clients` to use its loopback default. Set `admin_origin` to the exact browser
origin of the admin page, without a trailing slash.
To show retained paths and query values in Live Traffic, give the relevant site a `request_history_dir` on private persistent storage. [Field visibility and retention](protection.md#private-request-history)
Set `AEGRAIL_GATE_ADMIN_TOKEN_FILE` to a private readable file holding a newly generated random
token of at least 32 characters. Never store this file in Git. Start with
`aegrail-gate -config /path/to/config.json`. The Basic authentication username is `admin`; its
password is that token.

The admin HTTP listener accepts only an explicit loopback IP and port, separate from
the public listener. Replace any private-network bind with `127.0.0.1:9090` or `[::1]:9090`.
Use the operator tunnel or terminate TLS on the same machine and forward over loopback.
Set `admin_origin` to the exact HTTPS origin for a TLS proxy. HTTP origins require a literal
loopback IP. Every privileged request requires authentication. Mutations require an
exact matching Origin and pass Go's cross-origin protection. GET requests do not mutate policy.
The optional `admin_clients` list can narrow the default loopback prefixes (`127.0.0.0/8` and
`::1/128`). Compose binds administration only to container loopback and publishes no admin port.
Docker Desktop can masquerade other containers through host-published ports, so a host-loopback
port mapping does not provide the required isolation.
There are no anonymous admin health or state endpoints. Authentication attempts are globally
limited to 20 per minute; successful authentication clears that allowance.

## Isolated Compose example

This creates a new disposable NPM instance. It does not change an existing NPM configuration.
Set the host environment variable `AEGRAIL_GATE_ADMIN_TOKEN_FILE` to the private token file
outside the repository. Alternatively place it in `examples/admin-token.txt` (excluded from
Docker build context and Git). Run from `examples`:

```sh
docker compose config --quiet
docker compose up --build -d
```

The new NPM instance loads `npm-http.conf` through its custom HTTP include. It creates this
logging-free demonstration route without requiring UI setup. Do not add a second `demo.test`
host through NPM's management interface at `http://127.0.0.1:8181`:

| Setting | Value |
|---|---|
| Domain | `demo.test` |
| Scheme | `http` |
| Forward hostname | `aegrail-gate` |
| Forward port | `8080` |
| Forward Host header | original `demo.test` |
| Forward `X-Forwarded-For` | overwrite with `$remote_addr` |
| Advanced configuration | `access_log off;` and `error_log /dev/null;` |

NPM must overwrite the incoming forwarding header with one client IP, never append a chain.
The supplied include also overrides NPM's inherited trust of private-network `X-Real-IP` headers.
Confirm the generated NPM location uses `proxy_set_header X-Forwarded-For $remote_addr;`.
Only the immediate NPM address `10.247.20.2/32` is trusted. If the deployed NPM address differs,
change the static trusted prefix to that exact address. Do not trust an entire LAN or Docker range.
The supplied proxy host and mock disable access/error logging. NPM's fallback access formats
also contain only timestamp, status and method, never URLs, query strings or headers.

Open `http://127.0.0.1:8088` with `Host: demo.test` to reach the mock. A browser can use a local
hosts entry for `demo.test`, then visit `http://demo.test:8088`. The admin page is at
container loopback `http://127.0.0.1:9090/`, accessible through an operator exec/tunnel.
NPM joins only the front network and cannot reach that listener. Only the gate and mock join
the internal backend network. Neither the mock nor the gate public port is published to the host.
NPM public and management ports in this demonstration also bind host loopback.

Start the private browser tunnel from a host with a local Docker socket or Windows named pipe.
Pass the actual container ID reported by `docker compose -p aegrail-gate-smoke ps -q aegrail-gate`:

```sh
aegrail-gate admin-tunnel -container CONTAINER_ID
```

Open `http://[::1]:9090/`, sign in as `admin` using the private token file, and keep the
tunnel process running. Stop the tunnel with Ctrl+C. Restart it with the same command.
The tunnel checks that the active Docker context uses a local Unix socket or Windows named
pipe, pins that exact endpoint, binds only IPv6 host loopback, and relays each connection through `docker exec -i` to a fixed
container-loopback endpoint. The token travels in HTTP Basic authentication, never in process
arguments or a URL. No Docker socket is mounted into any container. Native standalone servers
can instead bind their own loopback admin listener directly; no tunnel is required.
IPv6 loopback is required for the tunnel: Docker Desktop can hairpin an IPv4 loopback service
through `host.docker.internal`, while the IPv6-only binding was verified inaccessible from NPM.
Eight simultaneous exec relays are allowed; each has a 35-second lifetime and bounded process cleanup.

The example alone passes `-demo-marker`, which enables the harmless exact header
`X-AegrailGate-Demo: marker` (rule 100001). Ordinary executable startup does not enable this rule.
Use the private admin interface to apply enforce mode, send the marker to the public example
host to observe 403 and its request ID, then roll back to detect-only and observe 200. The mock
receives ordinary clean requests in either mode. No external targets or attack payloads are needed.

To stop the disposable stack without deleting its state, run `docker compose stop` from
`examples` using the same project name and secret-file environment as startup. Restart with
`docker compose up -d`. If a custom project name is used, pass its actual gate container name
to `admin-tunnel`.

For an existing NPM, add only the prepared gate service to a dedicated shared front network
and give it an isolated backend network. Use the loopback admin listener with an operator
tunnel. Never publish the admin or backend publicly.
No existing production proxy configuration is modified by this repository.

## Trust and failure behavior

The gateway accepts only a single valid IP in `X-Forwarded-For` from a configured immediate
proxy. An untrusted peer or a forwarded chain falls back to the socket peer. It strips
`Forwarded`, `X-Real-IP` and all `X-Forwarded-*` before gate inspection, then constructs a fresh
upstream forwarding set. Backend TLS certificate checks remain enabled; environment proxy
settings cannot redirect upstream requests. Application Authorization headers are preserved.
The original HTTP/HTTPS scheme is preserved only from a single validated value supplied by a
trusted immediate proxy.

Dial and TLS handshake timeouts are five seconds, response-header timeout is 15 seconds and
total proxy handling is limited to 30 seconds. Upstream connection/header failures return a
generic 502; a total timeout before response headers also returns 502. A timeout or disconnect
after headers aborts the response stream. Proxy responses stream without whole-response buffering.
WebSocket upgrades require `protection.allow_websockets`. Server headers have a five-second deadline.
Read and write deadlines are 30 and 35 seconds. Headers are limited to 32 KiB. Admin request
bodies are limited to 64 KiB. The shared gate separately bounds inspected request bodies.

The state volume is writable by UID/GID 10001. Run a single gateway writer per state file.
The otherwise read-only container has a bounded 16 MiB non-executable `/tmp` filesystem for
Coraza's startup filesystem check and temporary inspection work.
Keep persistent state across recreation and back it up using your normal operator procedures.

The gateway uses Go's standard library for authentication, proxying and cross-origin checks.

## Verification

`go test ./internal/gateway` covers fixed routes, forwarding trust, stripped headers, unavailable
upstreams, admin authentication/origin checks and private admin configuration. All traffic uses
local mock servers and harmless request values. Run the complete Go checks from the repository
README before delivery. Container validation requires a local Docker Desktop engine; an
unavailable or inaccessible engine must be reported rather than treated as a passing build.
