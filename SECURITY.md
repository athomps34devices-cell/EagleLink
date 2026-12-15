# Security Policy

EagleLink is experimental networking software. Do not rely on it as the only security boundary for sensitive services.

## Reporting a vulnerability

Please do not publish exploit details in a public issue. Contact the repository owner privately through GitHub's security advisory feature if it is enabled, or request a private reporting channel.

## Authentication and transport

- Use a unique, high-entropy token (at least 32 random bytes) for every agent ID.
- Treat relay and agent JSON config files as secret material. Restrict filesystem access to them.
- Keep TLS certificate verification enabled on agents. Use a trusted certificate or configure the appropriate CA file.
- The insecure agent option disables certificate verification and is only appropriate for isolated tests.
- Protect the relay's private key and rotate any token that may have been exposed.
- The relay rejects unconfigured agent IDs and prevents a second simultaneous connection from reusing an active ID.

## Network exposure

- Restrict relay firewall access to the control port, data port, and only the public ports that must be exposed.
- Public service ports do not add end-user authentication. Any reachable client can attempt to use the forwarded service; enforce access control in that service or with a firewall.
- Do not expose administrative services through EagleLink unless they have their own strong authentication.
- Keep Python and the operating system updated.

## Resource controls and limitations

EagleLink 0.2 bounds relay connection workers and pending streams, expires pending requests, applies setup timeouts, limits agent-side concurrent streams, and checks control-channel heartbeats. These controls reduce accidental resource exhaustion but are not a substitute for operating-system limits, firewall policy, monitoring, or a security review.

The current protocol does not provide dynamic credential rotation, a management API, detailed per-agent rate limiting, or independent tenant isolation. Logs and command histories may contain sensitive host and network information; avoid putting tokens directly on command lines.
