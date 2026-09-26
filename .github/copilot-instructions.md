# our-network Development Instructions

## Project Mission

Build an independent, secure remote-access networking platform that allows users to connect to their own home networks and devices from outside their homes. Build our own protocol architecture, connection coordination, client software, and supporting infrastructure.

Do not build this product as a wrapper around Tailscale, ZeroTier, NetBird, Headscale, or another existing networking platform.

## Technical Requirements

- Use Go as the primary language.
- Keep the Go module path as `github.com/shuvokhan4248/our-network`.
- Preserve existing working code. Inspect the repository before proposing or making changes.
- Keep protocol, transport, cryptography, control plane, and client responsibilities separated.
- Reuse the existing frame implementation in `internal/protocol/frame.go`.
- Use established cryptographic libraries and standard algorithms. Never invent custom cryptographic primitives.
- Validate all untrusted input and enforce message-size limits.
- Never hardcode secrets or expose secrets in logs.
- Do not claim that the product is production-secure without an appropriate security review.

## Development Workflow

- Explain plans and important decisions in Bengali.
- Keep source code, identifiers, and technical documentation in clear English.
- Work on one small, meaningful milestone at a time.
- Inspect relevant existing files before editing.
- Avoid unnecessary dependencies. Explain the purpose of any proposed dependency.
- Format Go code with `gofmt`.
- Run relevant tests, including `go test ./...`, when appropriate.
- Report the actual files changed, commands run, test results, and known limitations.
- Never claim a command succeeded unless it was actually run.
- Do not commit, push, delete files, or perform destructive actions without explicit approval.
- Do not rewrite unrelated code or generate large amounts of code without a clear reason.

## Roadmap

1. Stabilize the existing framing protocol and project setup.
2. Implement a minimal TCP client/server using the existing framing code.
3. Design versioned protocol messages and connection lifecycle.
4. Design identity, authentication, secure key establishment, and replay protection.
5. Develop connection coordination, NAT traversal, and relay capabilities.
6. Build a CLI client first, followed by other clients as appropriate.
7. Conduct security reviews and reliability testing before making production claims.

## Immediate Priority

Create only the requested instructions or milestone changes. Do not implement the TCP client/server before that milestone is explicitly requested. Do not modify unrelated source files, commit, or push changes without explicit approval.
