# our-network
An independent networking platform for secure remote access to home networks and internet connections.

## Secure control connection prototype

This milestone provides a small TLS 1.3-or-newer client-server control
connection. Messages use the length-prefixed framing implementation in
`internal/protocol/frame.go` and a versioned protocol message envelope. The
server handles one persistent client connection, responds to heartbeats, and
exits cleanly when the client shuts down.

For local development, generate a short-lived self-signed certificate with
`localhost` as its name:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
	-keyout dev-key.pem -out dev-cert.pem -days 1 \
	-subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
```

Run the server in one terminal:

```sh
go run ./cmd/our-network -mode server \
	-cert dev-cert.pem -key dev-key.pem
```

In another terminal, run the client:

```sh
go run ./cmd/our-network -mode client \
	-ca dev-cert.pem -server-name localhost
```

The client should print:

```text
server response: hello from our-network server
```

To use a different local address or message, pass the same address to both
processes:

```sh
go run ./cmd/our-network -mode server -address 127.0.0.1:9100 \
	-cert dev-cert.pem -key dev-key.pem
go run ./cmd/our-network -mode client -address 127.0.0.1:9100 \
	-ca dev-cert.pem -server-name localhost -message "hello"
```

The previous plaintext invocation without certificate flags is intentionally no
longer supported. This prototype does not provide IP tunneling, a virtual
network adapter, NAT traversal, relay infrastructure, or production VPN
functionality. The self-signed certificate commands above are for local
development only; production identity and certificate management still need to
be designed and reviewed.
