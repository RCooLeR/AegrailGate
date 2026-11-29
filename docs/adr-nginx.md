# ADR 001 · Defer the native Nginx adapter

**Decision.** Ship the Go middleware and fixed-route HTTP gateway. Revisit a native adapter after a staging measurement identifies a concrete requirement, such as an installation that cannot insert an HTTP hop or a measured latency budget the gateway cannot meet. Keep PHP applications including Yii2, Laravel and Mautic for a separate gateway staging pilot.

## Adapter contract

The panel owns the site ID, portable policy schema, revision, validation request and rollback. An eventual agent must translate only the supported fields to a locally staged configuration for libmodsecurity v3. Pin the CRS archive and verify its signature and checksum at build or operator update time. Record its digest, the exact Nginx build/options, connector commit, libmodsecurity release and generated configuration digest together. A binary built for another Nginx version requires a separate compatibility check. [ModSecurity-nginx build and configuration](https://github.com/owasp-modsecurity/ModSecurity-nginx) · [CRS release verification](https://github.com/coreruleset/coreruleset/security)

Stage the versioned files outside the active include path. Use the local `modsecurity_rules_file` directive and test the complete candidate Nginx configuration with its exact production modules. Retain the last working include. Following an authorized reload, probe a private location using a harmless revision-specific marker, verify the responding worker generation and wait for old workers to drain. Only then may the agent acknowledge the applied revision and digests. On configuration, reload or probe failure, report the last confirmed revision, restore its include and verify it again. A file checksum or successful syntax check alone cannot establish that workers serve the revision.

## Compatibility gate

Exercise the same benign fixtures on both engines for body processors, URI normalization, exclusions, scoring, action semantics, body limits and event redaction. Keep a versioned capability matrix for the tested tuples. Reject a policy feature that lacks equivalent semantics. Differences in SecLang support, regular-expression engines and connector buffering can change outcomes even with identical CRS files. Support for this adapter would require a disposable Nginx image and explicit operator demand. [Coraza compatibility overview](https://www.coraza.io/docs/tutorials/introduction/)
