# Traffic protection controls

New policy schema version 2 enables a ready-to-use profile for Go applications and PressProut.
Historical version 1 revisions retain their original WAF behavior. Opening an existing version 1
state file appends an upgrade revision with the complete profile while preserving its mode and exceptions.
The shared control panel applies the same settings in an embedded application or standalone gateway.

| Setting | Default |
|---|---:|
| General requests per client IP per minute | 600 |
| Self-identified crawler requests per IP per minute | 120 |
| General 404 responses per IP per minute | 30 |
| Self-identified crawler 404 responses per IP per minute | 10 |
| Failed configured login POSTs per window | 5 |
| Configured account-recovery/reset POSTs per window | 5 |
| Login/recovery counting window | 10 minutes |
| Temporary lockout | 30 minutes |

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

404 exemptions are exact paths; defaults are `/favicon.ico`, `/robots.txt` and
`/apple-touch-icon.png`. Login, recovery and exemption paths accept a trailing slash equivalently;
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
a capacity decision (HTTP 503 in enforce mode); existing tracked clients continue using their own
allowance. Idle rate-only records expire after one minute. Authentication counters expire at their
configured window and locks at their lockout deadline. The store's expiration timer prunes idle
records even without subsequent requests. Counters and temporary locks are process-local and reset
on restart; versioned settings and explicit access lists persist with the policy.

The protection JSON fields are `rate_enabled`, `requests_per_minute`, `not_found_per_minute`,
`crawler_requests_per_minute`, `crawler_not_found_per_minute`, `login_failures`, `reset_attempts`,
`window_minutes`, `lockout_minutes`, `brute_force`, `wordpress_probes`, `allow_ips`, `block_ips`,
`login_paths`, `reset_paths` and `ignore_404`. Events use fixed rule IDs 1200001 through 1200007 and
static labels; counters never retain request URLs, queries, header values or bodies.
