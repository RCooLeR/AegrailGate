# ADR 001 · Use a dedicated native Nginx adapter

**Decision.** Support a dedicated Linux Nginx build with the OWASP Coraza Nginx connector and libcoraza at a pinned version. The connector checks traffic inside the Nginx worker, which proxies permitted requests directly to the configured backend. Keep the embedded Go middleware and standalone HTTP gateway available. Nginx Proxy Manager continues to use the gateway topology.

## Adapter contract

Gate owns the site ID, portable policy, revision history and rollback. The native helper renders trusted SecLang from that policy and the same pinned Coraza configuration and OWASP CRS bundle used by the Go adapter. The native worker evaluates inbound rules through detection PL4. A policy's blocking paranoia level determines which matches contribute to enforcement. The helper supplies IP and traffic-control decisions over local IPC using the shared Gate counters. Backend response feedback is limited to the supported fixed-upstream topology.

The build pins Nginx and its connector as a pair, checks source archive digests, records the native dependency versions, and ships their licenses. A module carried over to another Nginx binary requires separate ABI and behavior verification. [Image build](../native/nginx/Dockerfile) · [Native notices](../licenses/NATIVE-NGINX-NOTICE)

## Revision acknowledgement

The helper stages versioned rules and records their SHA-256 digest before checking the candidate with the same Nginx binary and modules. It reloads Nginx, proves that the candidate's private Coraza marker is active, and confirms that the old worker has drained. A successful syntax check alone cannot confirm activation. If activation fails, the helper restores and checks the previous generation. Serving stops if recovery cannot be confirmed.

## Compatibility

Compatibility is scoped to the dedicated one-worker Linux profile and its matching connector. The local fixture exercises clean traffic, detect-only and enforce, rollback, exact forwarded bytes, body size, protected-host isolation and log redaction. Go tests exercise the generated rules and guard feedback using harmless fixtures. Other installed Nginx builds and response rewriting or caching topologies require their own compatibility checks. [Native demo and deployment contract](nginx-native.md)

## Future ModSecurity adapter

Upstream describes the Coraza Nginx connector as experimental. This local integration keeps the existing Coraza engine and shares its rule behavior and Gate-specific operators. A site that specifically requires libmodsecurity v3 would need a separate adapter. Pin the Nginx build options, ModSecurity-nginx connector commit, libmodsecurity release and CRS digest together. Load the staged rules with `modsecurity_rules_file` and use the same private worker confirmation and rollback contract. [Coraza Nginx connector](https://github.com/corazawaf/coraza-nginx) · [ModSecurity-nginx connector](https://github.com/owasp-modsecurity/ModSecurity-nginx)

Before offering that adapter, compare request buffering, URI normalization, body parsers, exclusions, anomaly scoring, traffic controls and sanitized events on both engines using the same benign fixtures. A shared policy version may be acknowledged only for settings the serving engine supports. Yii2, Laravel and Mautic remain candidates for a separate gateway staging pilot.
