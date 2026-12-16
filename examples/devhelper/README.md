# Local DevHelper profile

The [DevHelper UI](http://127.0.0.1:8787/) runs through native Gate. The [Gate panel](http://[::1]:9093/?site=development) uses the private Docker-exec tunnel. Both open without a password. The panel checks the loopback peer, the browser's Host header, and the origin of policy changes. Use this profile on a trusted single-user workstation.

| Entry point | Destination |
| --- | --- |
| `127.0.0.1:8787` | Protected DevHelper UI, with the installed Windows app listening on `127.0.0.1:18789` |
| `<development-host>:8091` | Protected HTTP path to the existing Development Nginx on port 80 |
| `rcooler-dev.rcooler.local:8443` | Optional protected HTTPS test path to the same site's existing HTTPS vhost, with per-client certificate trust |
| `localhost:8091/__gate_fixture` | Static Nginx fixture. Synthetic requests end here |
| `[::1]:9093` | Management, rule events and live traffic for site `development` |

The HTTP allowlist is the intersection of exact Nginx vhost names and Windows hosts-file entries mapped to loopback. Each route has a fixed local upstream. The profile groups these entry points under one development policy. Start in detect-only. The existing stack ports 80 and 443 remain available directly, as does the DevHelper backend on loopback port 18789. The native adapter's default body cap is 1 MiB. A development site's own HTTP-to-HTTPS redirect can lead to its ordinary HTTPS entry point.

## Start on Windows with Docker Desktop

Run these commands from the Gate checkout using PowerShell. Ports 8787, 18789, 8091 and 9093 must be available. If DevHelper is already serving on 8787, stop that instance through its normal console before starting this profile.

```powershell
$env:DOCKER_CONTEXT = 'desktop-linux'
$env:GOWORK = 'off'
$runDir = Join-Path $env:LOCALAPPDATA 'AegrailGate\devhelper'
New-Item -ItemType Directory -Force $runDir | Out-Null
$env:DEVHELPER_GATE_HOSTS = Join-Path $runDir 'hosts.conf'
[IO.File]::WriteAllText($env:DEVHELPER_GATE_HOSTS, (& .\examples\devhelper\hosts.ps1))
Start-Process -FilePath 'D:\Development\devhelper.exe' -WorkingDirectory 'D:\Development' -ArgumentList 'serve','--http','127.0.0.1:18789' -WindowStyle Hidden
docker compose -f examples/devhelper/compose.yaml up --build -d
go run ./cmd/aegrail-nginx admin-tunnel --container aegrail-devhelper-gate-1 --port 9093
```

The last command runs the panel tunnel in the foreground. The compose project owns its policy volume and network. Regenerate `hosts.conf` and recreate the Gate service after changing the site's Windows hosts entry or the stack's vhost list.

### Resume an existing setup after Windows restarts

Open Docker Desktop and wait for its Linux engine to start. From the Gate checkout, pass the full path to your verified local Windows `aegrail-nginx` executable.

```powershell
.\examples\devhelper\resume.ps1 -TunnelBinary 'D:\path\to\aegrail-nginx.exe'
```

The script starts the installed DevHelper backend, the existing Gate container, and the private panel tunnel as needed. It reports port conflicts without stopping their owners. Rerun the script after resolving the reported conflict. The existing container keeps its policy volume and retains the HTTPS binding if you enabled it before restarting Windows.

### HTTPS test path

The HTTPS override covers the single RCooler development site. A network-isolated init container issues a 30-day test certificate. Gate owns the leaf key in a separate Docker volume. The temporary test CA signing key lives in memory for that issuance. Gate validates the existing upstream with the public mkcert CA, and the shared Nginx retains its own TLS keys.

```powershell
$env:DEVHELPER_GATE_UPSTREAM_CA = Join-Path $env:LOCALAPPDATA 'mkcert\rootCA.pem'
docker compose -f examples/devhelper/compose.yaml -f examples/devhelper/compose.https.yaml up -d
docker exec aegrail-devhelper-gate-1 cat /etc/nginx/devhelper-tls/root.pem | Set-Content -Encoding ascii (Join-Path $runDir 'gate-test-ca.pem')
```

From WSL use the path to that **public** test CA on the mounted Windows drive. The request stays on loopback and verifies the certificate for the development hostname.

```sh
curl --noproxy rcooler-dev.rcooler.local --resolve rcooler-dev.rcooler.local:8443:127.0.0.1 \
  --cacert "$GATE_TEST_CA" -I https://rcooler-dev.rcooler.local:8443/
```

On the test workstation, Windows HTTPS inspection reissues the certificate under its untrusted root. The per-request CA check works in WSL. The profile installs no system trust or inspection exception.

## Exercise and rollback

Run `go run ./examples/devhelper` from the Gate checkout. The default exercise checks the development site is in detect-only and sends benign inputs to a static Nginx GIF on loopback. It checks one real detector from each of the 14 inbound CRS families, Gate's WordPress route classification, and a clean baseline. Examples include the Northwind sample database name for SQL injection and an ordinary HTML heading for XSS. The static handler returns 405 for PROPFIND and POST. Those requests still undergo WAF inspection. Each response must come from the fixture on the same policy revision.

The command prints a Markdown table with the exact test URL and query, any case-specific header or form input, the HTTP status, the primary traffic rule, and all correlated event IDs. Click a request ID in the report to see its Live Traffic row. Its rule IDs link to the rule descriptions, and its request ID opens the individual events. Results describe the matched signatures in this run. Use `go run ./examples/devhelper -markers` to exercise the older synthetic audit markers with IDs 1300001 through 1300014.

Open [DevHelper Live Traffic](http://[::1]:9093/?site=development&tab=traffic). The local profile records sanitized request targets on its private Gate volume even with the panel closed. Each row shows the HTTP path and query. Expand its query fields to see decoded values. The Northwind and HTML-heading examples retain their `topic` text. The session identifier value is redacted. Restarting restores recent captured rows. [Production configuration, redactions and retention](../../docs/protection.md#private-request-history)

Run `go run ./examples/devhelper/blocking` for a separate enforcement rehearsal. It uses a throwaway native container with networking disabled, no application upstream and fresh in-memory policy storage. Each of the 14 harmless marker headers has an explicit synthetic deny action there. The script checks for a clean 200 and a 403 with a matching blocked event for every marker. This exercises enforcement and reporting. Individual CRS attack signatures require separate evidence.

Use **History** to restore the preceding policy. To remove Gate from the DevHelper UI, stop the tunnel with Ctrl+C if it is running in the foreground. If you used the resume script, use `netstat -ano` and `Get-Process -Id` to identify the tunnel executable that owns `[::1]:9093`, then stop that process. Run `docker compose -f examples/devhelper/compose.yaml stop` with the host-include environment variable set, stop the DevHelper backend process for port 18789, then start the installed app from `D:\Development` on its original `127.0.0.1:8787` listener. The policy volume survives this procedure.
