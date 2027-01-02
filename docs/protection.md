# Traffic protection controls

New policy schema version 2 enables a ready-to-use profile for Go applications and PressProut.
Historical version 1 revisions retain their original WAF behavior. Opening an existing version 1
state file appends an upgrade revision with the complete profile while preserving its mode and exceptions.
The shared control panel applies the same settings in an embedded application or standalone gateway.

| Setting | Default |
|---|---:|
| General requests per client IP per minute | 1200 |
| Self-identified crawler requests per IP per minute | 120 |
| General 404 responses per IP per minute | 60 |
| Self-identified crawler 404 responses per IP per minute | 10 |
| Request and 404 temporary cooldown | 1 minute |
| Failed configured login POSTs per window | 5 |
| Configured account-recovery/reset POSTs per window | 5 |
| Login/recovery counting window | 10 minutes |
| Login/recovery temporary lockout | 30 minutes |

Rate controls, brute-force controls and WordPress probe detection are enabled independently.
Crawler limits of zero inherit the general threshold. A crawler setting can tighten the general
limit but cannot make it more permissive. Classification uses a self-identified bot/crawler/spider
User-Agent only; no header value is retained or trusted. Unidentified clients receive the general
limit. Temporary locks belong to the IP, so changing the User-Agent does not clear a lock.

The request rate checks the next request after the allowance is consumed. Login failures,
recovery attempts and 404 responses are counted after a response; reaching a threshold locks
subsequent requests. Locks affect the entire protected site for that IP, expire automatically,
and are not extended by requests during an active lock. Each site maintains independent counters.
Changing from enforce to detect-only records the same decisions and permits traffic to proceed.

A positive `rate_cooldown_minutes` sets the cooldown for both request and 404 limits. Zero or an
omitted value uses `lockout_minutes`. Login failures and recovery attempts always use
`lockout_minutes`. Their counters survive a shorter traffic cooldown. A login or recovery response
already in flight can trigger a longer lock. The Go handler reports the remaining seconds in
`Retry-After` on a 429.

Explicit IP/CIDR blocks take precedence over IP/CIDR allowlisting. An allowlisted client bypasses
rate and brute-force lock decisions while still contributing to its counters. It remains subject to
the WAF, explicit IP blocks, platform probe detection and bounded resource capacity. Removing an
allowlist entry therefore does not silently reset recent counters. An operator can clear a temporary
block in the panel; this resets that IP's counters but never removes an explicit blocklist entry.

Login failures are configured POST paths returning HTTP 401 or 403. Defaults cover
`/api/v1/session`, `/login` and `/signin`. A successful login does not reset a shared IP's failure
allowance. Recovery attempts count every configured POST regardless of response status. PressProut's
`/api/v1/account-recovery/request` and `/api/v1/account-recovery/reset` are included, along with
`/forgot-password` and `/reset-password`. The controls do not inspect bodies, credentials, usernames
or reset tokens. HTML login forms that indicate failure with HTTP 200 need application integration
or an appropriate failure status to contribute to this counter.

404 exemptions are exact paths; defaults are `/favicon.ico`, `/robots.txt`,
`/apple-touch-icon.png` and `/.well-known/security.txt`. Login, recovery and exemption paths accept a trailing slash equivalently;
they do not accept regular expressions or wildcards. A zero 404 threshold disables that specific
general limit. A positive crawler 404 threshold can still protect against repeated crawler misses.
A zero recovery threshold disables recovery-attempt counting.

WordPress probe detection matches complete path segments, including nested installations:
`wp-login.php`, `wp-admin`, `wp-json`, `wp-content`, `wp-includes`, `wp-cron.php`, `wp-signup.php`,
`wp-register.php` and `xmlrpc.php`. It also recognizes the `rest_route` query key without examining
its value. Ordinary paths containing similar text remain valid. PressProut's compatibility comment
feeds, including `/comments/feed/` and `/?feed=comments-rss2`, remain valid. Disable this detector
for a genuine WordPress backend. It requires no DNS, geolocation, external feed or network lookup.

State retains at most 4,096 client IPs per site. Active counters and locked clients are never evicted
to admit a fresh address. If all slots remain occupied, a new client needing tracked state receives
a capacity decision (HTTP 503 in enforce mode and also in native NPM detect-only). Existing tracked clients continue using their own
allowance. Idle rate-only records expire after one minute. Authentication counters expire at their
configured window and locks at their lockout deadline. The store's expiration timer prunes idle
records even without subsequent requests. Counters and temporary locks are process-local and reset
on restart; versioned settings and explicit access lists persist with the policy.

The protection JSON fields are `rate_enabled`, `requests_per_minute`, `not_found_per_minute`,
`crawler_requests_per_minute`, `crawler_not_found_per_minute`, `verify_crawlers`, `trusted_monitor_cidrs`, `login_failures`, `reset_attempts`,
`window_minutes`, `lockout_minutes`, optional `rate_cooldown_minutes`, `brute_force`, `wordpress_probes`, `allow_ips`, `block_ips`,
`login_paths`, `reset_paths`, `ignore_404`, `max_body_bytes`, `max_arguments` (optional flattened argument cap override up to 1,000,000; 0 uses the default 65,536), and `route_body_limits`. Events use fixed rule IDs 1200001 through 1200007 and
static labels; counters never retain request URLs, queries, header values or bodies.

## Private request history

Open the site's private **Live traffic** page. Each captured row shows the retained HTTP path and query. Expand the query fields to read decoded values, or search for a path or request ID. Rule IDs link to their catalog entries. Browsers omit URL fragments from HTTP requests. A rejection before Gate receives the target can leave that field empty.

| Adapter | Enable recording for a site |
| --- | --- |
| Native Nginx | Start `aegrail-nginx serve` with `--request-history-dir /var/lib/aegrail-gate/request-history` on its private persistent volume. Keep operator authentication and the private admin listener enabled. |
| Go gateway | Set `"request_history_dir": "/var/lib/aegrail-gate/request-history"` on that site's entry in the gateway JSON. Mount that directory on private persistent storage and restart the gateway. |
| Embedded Go | After opening the store, call `store.EnableRequestHistory(siteID, privateDirectory)` and handle the returned error. Flush with `store.CloseRequestHistory()` during shutdown. The host application supplies operator authentication and authorization. |

Use an absolute private directory owned by the Gate service account, outside web roots, access-log shippers and public shares. Use one writer per site and directory. On Windows, restrict the directory ACL to its owner and authorized operators. Treat backups as private traffic data with their own expiry. The private panel and its authenticated JSON response can show retained targets. Rule events, policy revisions and the native access log omit them. If storage fails, the panel reports it and request inspection continues.

Gate records new requests even when the panel is closed. The per-site limit is 512 completed requests or 24 hours, whichever is reached first. Restarting restores saved rows and their retained rule IDs. Writes are batched, so an abrupt shutdown can lose the most recent batch. Rows are pruned while serving and expired records are excluded on restore. When retiring a site or disabling capture, stop its writer and remove its private history snapshot according to your retention policy. An offline volume needs its own expiry. The private history is separate from the policy rollback file.

The default query fields are `topic`, `q`, `s`, `page`, `sort`, `lang` and `rest_route`. Other values display as `[redacted]`. The operator can add public fields under **Live traffic**. Changes affect future requests. Use fields intended for public input. Search text and ordinary path segments can still contain personal data. Gate also masks credential-like strings, opaque path components and sensitive authentication routes. Capture excludes request bodies, cookies and authorization headers.
