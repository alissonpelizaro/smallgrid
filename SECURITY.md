# Security policy

SmallGrid is meant to run inside critical infrastructure networks and to hold sensitive data about small utilities. We take reports seriously.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the **Security** tab of this
repository and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it (a capture file helps), and its impact. We will
acknowledge the report within 5 business days and keep you updated until it is fixed. We are happy
to credit you in the release notes.

## Design commitments

- The engine only reads traffic. It never sends packets to the monitored network.
- No third-party runtime dependencies.
- Malformed or hostile traffic must never crash the engine; report any input that does.
