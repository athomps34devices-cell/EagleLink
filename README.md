# EagleLink

EagleLink is an experimental, standard-library-only Python TCP reverse tunnel. A relay on a publicly reachable host accepts incoming TCP clients and forwards each connection through an authenticated TLS tunnel to a service behind NAT or a restrictive network.

Version 0.2 adds multiple named agents, per-agent credentials, JSON configuration, reconnect/heartbeat handling, bounded resource use, pending-connection cleanup, and Windows/Linux launch helpers.

> **Status:** Experimental. This is not a hardened replacement for a production VPN or access gateway. Read SECURITY.md before exposing services.

## How it works

- The relay listens on a control port, a data port, and one public TCP port per configured agent.
- Each agent makes an outbound TLS control connection to the relay and authenticates using its agent ID and its own token.
- A client connecting to an agent's public port causes the relay to send an OPEN request over that agent's control connection.
- The agent connects back to the relay's TLS data port, identifies the request, and connects to its configured local TCP target.
- The relay bridges the client and target bytes in both directions.

Each configured agent has a distinct token and public port. Several agents can share one relay, but each agent ID can have only one active connection at a time. Version 0.2 changes the control/data protocol; upgrade the relay and all agents together, because v0.1 agents cannot connect to a v0.2 relay.

## Requirements

- Python 3.10 or newer.
- A publicly reachable relay host, or a network path that allows clients to reach the relay.
- TCP access to the relay's control port, data port, and the public port(s) you configure.
- A TLS certificate and private key for the relay.

There are no third-party Python dependencies.

## Quick start

### 1. Prepare the relay

Create a certificate and key on the relay host. For a real deployment, use a certificate issued by a trusted CA for the relay's DNS name. For a local test, a self-signed certificate with a matching subject alternative name can be used.

Create a strong, unique token for every agent:

\`\`\`sh
python -c "import secrets; print(secrets.token_urlsafe(32))"
\`\`\`

Copy examples/relay.json.example to relay.json. Replace the example tokens with generated secrets, and set the certificate/key paths and public ports. Keep relay.json, private keys, and tokens out of source control.

Start the relay:

\`\`\`sh
python eaglelink.py relay --config relay.json
\`\`\`

### 2. Prepare each agent

Copy examples/agent.json.example to a private config file for each machine (for example, agent-minecraft.json). Set:
- server to the relay's DNS name or IP address.
- agent_id to the matching key under the relay's agents object.
- token to that agent's matching token from the relay configuration.
- ca to a certificate/CA file that verifies the relay certificate.
- target_host and target_port to the local service.

Start the agent:

\`\`\`sh
python eaglelink.py agent --config agent-minecraft.json
\`\`\`

You can run multiple agent processes on different machines, each with its own agent ID, token, config file, local target, and public port. The same agent config can be restarted after a disconnect; the client reconnects automatically with a capped exponential backoff.

### 3. Test the published service

Connect a client to the relay's configured public port. For a local test, use 127.0.0.1:<public_port> from a machine that can reach the relay.

## Configuration

The example files document all supported settings.

### Relay settings

- bind: local address for relay listeners (default 0.0.0.0).
- control_port / data_port: agent control and TLS data ports (defaults 7443 / 7444).
- cert / key: relay TLS certificate and private key.
- agents: object keyed by agent ID. Each entry contains a unique token and public_port.
- max_pending: maximum public connections waiting for an agent to open their data channel.
- max_streams_per_agent: maximum pending plus active streams for each configured agent.
- pending_timeout: seconds before an unopened public connection is discarded.
- connect_timeout: TLS and connection setup timeout.
- idle_timeout: optional per-stream inactivity timeout; 0 disables it.
- worker_limit: maximum simultaneous relay connection workers.
- heartbeat_interval / heartbeat_timeout: control-channel liveness checks.

### Agent settings

- server, control_port, data_port: relay connection information.
- agent_id, token: credentials for one relay agent entry.
- ca: certificate or CA file used to validate the relay. System trust roots are used when omitted.
- insecure: disables certificate validation. Use only for isolated testing.
- target_host, target_port: local TCP service.
- max_streams: maximum simultaneous streams handled by this agent.
- connect_timeout, idle_timeout, reconnect_max_delay: connection and reliability controls.

## Command-line compatibility

The original single-agent command line still works:

\`\`\`sh
python eaglelink.py relay --public-port 25565 --token YOUR_TOKEN --cert relay-cert.pem --key relay-key.pem
python eaglelink.py agent --server relay.example.com --token YOUR_TOKEN --ca relay-cert.pem --target-port 25565
\`\`\`

The default legacy agent ID is default. Prefer JSON configuration files so secrets do not appear in process command lines.

See all options with:

\`\`\`sh
python eaglelink.py --help
python eaglelink.py relay --help
python eaglelink.py agent --help
\`\`\`

## Windows launch helpers

Copy an example config, edit it, and run:

\`\`\`powershell
Copy-Item examples\\relay.json.example relay.json
.\\scripts\\start-relay.ps1
\`\`\`

For an agent:

\`\`\`powershell
Copy-Item examples\\agent.json.example agent.json
.\\scripts\\start-agent.ps1
\`\`\`

You can pass an alternate config path as the first script argument. On Linux/macOS, use scripts/start-relay.sh or scripts/start-agent.sh.

## Tests

Run from the repository root:

\`\`\`sh
python -m unittest discover -s tests -v
\`\`\`

On Windows, scripts/run-tests.ps1 is also provided. CI tests Python 3.10 through 3.13.

## Limitations

- One active process per agent ID; a second connection with the same ID receives BUSY.
- This transports TCP only. It does not provide UDP, a VPN interface, DNS, or client-side access control.
- Anyone who can reach a public port can attempt to connect to the published service. Add authorization at the service layer or restrict the network with firewall rules.
- The relay and agent must be reachable on their configured TCP ports.
- There is no administrative API, dynamic route registration, multi-tenant isolation, or live credential rotation.
- The implementation is experimental and has not received an independent security audit.

See SECURITY.md for operational guidance.
