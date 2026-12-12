# Demo walkthrough (about 3 minutes)

A script for recording a demo, or for showing ParallelF live in an
interview. It assumes a Linux host with KVM where `make up`,
`make agent-install`, `make wg-agent-install` and `make ng-sensor-install`
have already been run (see the [README](../README.md#quick-start)).

Before you start, run `make verify-netguard` once. It leaves an incident
behind for the AI Investigator to work on.

| Time | Show | Say |
|---|---|---|
| 0:00 | `make ps`, then the dashboard Overview at <http://localhost:3000> after signing in as `owner` | Seven services, each owning its PostgreSQL schema. Keycloak handles sign-in. The browser only ever holds a session cookie, never a token. |
| 0:20 | **Cloud**: create a NAT network, then a `cirros` VM. Watch it go PENDING, SCHEDULED, RUNNING | The control plane schedules the VM against quotas. The node agent on this host drives libvirt and reports back. The VM got its address from a DHCP reservation. |
| 0:50 | **VPN**: enrol a device (the key is generated in the browser), activate, revoke | The server never sees the private key. Activation needs a fresh sign-in and expires in the kernel. Revocation reaches the gateway in under 10 s. |
| 1:20 | **Network Monitoring**: alerts, then open the incident | Suricata watches only ParallelF's own interfaces. Each alert is attributed to the VM or VPN device that caused it. Evidence on an incident is append-only. |
| 1:45 | **Security Lab**: an environment's isolation proof | A lab environment is READY only after the IDS has seen its escape attempts fail. |
| 2:05 | **AI Investigator**: run an investigation on the incident, open the report, approve it | The model can only call read-only tools. Each claim must cite evidence it retrieved, or the report is marked `needs_review`. |
| 2:30 | GitHub Actions: a green run of the Stack job; `docs/testing.md` | Every pull request boots all of this on a KVM runner and runs integration, browser, load and chaos tests, plus a restore drill. p95 is 11 ms at 50 requests/s, and writes resume 1 s after a PostgreSQL restart. |
| 2:50 | `docs/security/threat-verification.md` | All 25 threats in the model are mapped to the checks that verify them, including the ones still open. |

Recording tips: use a 1280×800 browser window, have `viewer` signed in
from a second browser profile to show the read-only view, and keep a
terminal open with `make logs` for the parts that happen on the host.
