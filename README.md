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

## Windows home gateway agent

The gateway agent creates an outbound TLS 1.3 control connection to the server
and performs authenticated registration before sending periodic heartbeats. It
does not forward LAN traffic yet.

Generate a gateway identity once. The command refuses to overwrite an existing
private-key file:

```sh
go run ./cmd/our-network -mode generate-identity \
	-identity-key gateway-key.pem
```

Copy the printed fingerprint into a trusted allowlist file, for example
`trusted-gateways.txt`. The control server accepts only fingerprints listed in
that file.

Run the long-running control server in one terminal using the development
certificate and allowlist:

```sh
go run ./cmd/our-network -mode control-server \
	-address 127.0.0.1:9000 -cert dev-cert.pem -key dev-key.pem \
	-trusted-gateways trusted-gateways.txt
```

Run the gateway agent in another terminal:

```sh
go run ./cmd/our-network -mode gateway \
	-address 127.0.0.1:9000 -ca dev-cert.pem \
	-server-name localhost -identity-key gateway-key.pem \
	-registration-timeout 10s -heartbeat-interval 5s
```

Press `Ctrl+C` in the gateway terminal to send a clean shutdown message. The
server then exits after completing that connection.

To use a different local address or message, pass the same address to both
processes:

```sh
go run ./cmd/our-network -mode server -address 127.0.0.1:9100 \
	-cert dev-cert.pem -key dev-key.pem
go run ./cmd/our-network -mode client -address 127.0.0.1:9100 \
	-ca dev-cert.pem -server-name localhost -message "hello"
```

The previous plaintext invocation without certificate flags is intentionally no
longer supported. This milestone provides authenticated gateway registration
only. It does not provide client association, IP tunneling, a virtual network
adapter, NAT traversal, relay infrastructure, full-tunnel routing, automatic
reconnect, LAN forwarding, or routing changes. The self-signed certificate and
file allowlist commands above are for local development only; production
identity storage, rotation, authorization, and security review still need to be
designed.
