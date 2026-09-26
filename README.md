# our-network
An independent networking platform for secure remote access to home networks and internet connections.

## TCP communication prototype

This milestone provides a small, unencrypted TCP client-server exchange using the
length-prefixed framing implementation in `internal/protocol/frame.go`. The
server handles one client connection and then exits.

Run the server in one terminal:

```sh
go run ./cmd/our-network -mode server
```

In another terminal, run the client:

```sh
go run ./cmd/our-network -mode client
```

The client should print:

```text
server response: hello from our-network server
```

To use a different local address or message, pass the same address to both
processes:

```sh
go run ./cmd/our-network -mode server -address 127.0.0.1:9100
go run ./cmd/our-network -mode client -address 127.0.0.1:9100 -message "hello"
```

This prototype does not provide encryption, authentication, NAT traversal,
tunneling, or production VPN functionality.
