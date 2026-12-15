# Security Policy

EagleLink is experimental networking software. Do not rely on it as the only security boundary for sensitive services.

## Reporting a vulnerability

Please do not publish exploit details in a public issue. Contact the repository owner privately through GitHub's security advisory feature if it is enabled, or request a private reporting channel.

## Operational guidance

- Use a unique high-entropy token and protect it like a password.
- Keep TLS certificate verification enabled on agents.
- Restrict relay firewall access to the required TCP ports.
- Keep Python and the operating system updated.
- Do not expose unauthenticated administrative services.
- Treat logs and command histories as potentially sensitive.
