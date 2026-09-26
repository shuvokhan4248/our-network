package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/shuvokhan4248/our-network/internal/client"
	"github.com/shuvokhan4248/our-network/internal/control"
	"github.com/shuvokhan4248/our-network/internal/gateway"
	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

const (
	MaxTrustedGatewayFileSize = 1 << 20
	MaxTrustedGatewayLines    = 4096
	MaxTrustedGatewayLineSize = 128
)

func main() {
	mode := flag.String("mode", "server", "run as server, client, gateway, remote-client, control-server, or generate-identity")
	address := flag.String("address", transport.DefaultAddress, "TCP address to listen on or connect to")
	message := flag.String("message", "hello from our-network client", "message sent by the client")
	certificate := flag.String("cert", "", "server certificate PEM file")
	key := flag.String("key", "", "server private key PEM file")
	ca := flag.String("ca", "", "client trusted CA certificate PEM file")
	serverName := flag.String("server-name", "localhost", "expected server certificate name")
	heartbeatInterval := flag.Duration("heartbeat-interval", gateway.DefaultHeartbeatInterval, "gateway heartbeat interval")
	identityKey := flag.String("identity-key", "", "gateway Ed25519 private key PEM file")
	trustedGatewayFile := flag.String("trusted-gateways", "", "file containing trusted gateway SHA-256 fingerprints")
	trustedClientFile := flag.String("trusted-clients", "", "file containing trusted client SHA-256 fingerprints")
	clientAuthorizationFile := flag.String("client-authorizations", "", "file containing client and gateway fingerprint pairs")
	gatewayFingerprint := flag.String("gateway", "", "gateway fingerprint requested by remote-client")
	registrationTimeout := flag.Duration("registration-timeout", control.RegistrationTimeout, "gateway registration timeout")
	flag.Parse()

	switch *mode {
	case "generate-identity":
		if *identityKey == "" {
			fmt.Fprintln(os.Stderr, "generate-identity requires -identity-key")
			os.Exit(1)
		}
		gatewayIdentity, err := identity.Generate()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := gatewayIdentity.Save(*identityKey); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fingerprint, err := gatewayIdentity.Fingerprint()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("gateway identity fingerprint: %s\n", fingerprint)
	case "server":
		config, err := loadServerTLSConfig(*certificate, *key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("our-network server listening on %s\n", *address)
		if err := transport.ListenAndServeOnce(*address, config, []byte("hello from our-network server")); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("client exchange completed")
	case "client":
		config, err := loadClientTLSConfig(*ca, *serverName)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		response, err := transport.Exchange(*address, config, []byte(*message))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("server response: %s\n", response)
	case "remote-client":
		config, err := loadClientTLSConfig(*ca, *serverName)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *identityKey == "" || *gatewayFingerprint == "" {
			fmt.Fprintln(os.Stderr, "remote-client requires -identity-key and -gateway")
			os.Exit(1)
		}
		clientIdentity, err := identity.Load(*identityKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		remoteClient, err := client.New(client.Config{ServerAddress: *address, TLSConfig: config, Identity: clientIdentity, Gateway: *gatewayFingerprint, Timeout: *registrationTimeout, HeartbeatInterval: *heartbeatInterval})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		result, err := remoteClient.Run(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("client associated with gateway %s\n", result.GatewayFingerprint)
	case "gateway":
		config, err := loadClientTLSConfig(*ca, *serverName)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *identityKey == "" {
			fmt.Fprintln(os.Stderr, "gateway requires -identity-key")
			os.Exit(1)
		}
		gatewayIdentity, err := identity.Load(*identityKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		agent, err := gateway.New(gateway.Config{
			ServerAddress:       *address,
			TLSConfig:           config,
			HeartbeatInterval:   *heartbeatInterval,
			Identity:            gatewayIdentity,
			RegistrationTimeout: *registrationTimeout,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Printf("our-network gateway connecting to %s\n", *address)
		if err := agent.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("gateway shutdown completed")
	case "control-server":
		config, err := loadServerTLSConfig(*certificate, *key)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		trustedFingerprints, err := loadTrustedFingerprints(*trustedGatewayFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		registry, err := control.NewRegistry(trustedFingerprints)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		trustedClients, err := loadFingerprintList(*trustedClientFile, "control-server requires -trusted-clients")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		authorizations, err := loadAuthorizations(*clientAuthorizationFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		clientRegistry, err := control.NewClientRegistry(trustedClients, authorizations)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		server, err := control.NewServerWithRegistries(registry, clientRegistry, config, control.ServerConfig{
			RegistrationTimeout:   *registrationTimeout,
			RegisteredReadTimeout: control.RegisteredReadTimeout,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Printf("our-network control server listening on %s\n", *address)
		if err := server.ListenAndServe(ctx, *address); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unsupported mode %q: use server, client, gateway, remote-client, control-server, or generate-identity\n", *mode)
		os.Exit(2)
	}
}

func loadServerTLSConfig(certificateFile, keyFile string) (*tls.Config, error) {
	if certificateFile == "" || keyFile == "" {
		return nil, fmt.Errorf("server requires -cert and -key")
	}
	certificate, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}, nil
}

func loadClientTLSConfig(caFile, serverName string) (*tls.Config, error) {
	if caFile == "" {
		return nil, fmt.Errorf("client requires -ca")
	}
	certificatePEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certificatePEM) {
		return nil, fmt.Errorf("parse client CA certificate")
	}
	return &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS13}, nil
}

func loadTrustedFingerprints(path string) ([]string, error) {
	return loadFingerprintList(path, "control-server requires -trusted-gateways")
}

func loadFingerprintList(path, emptyMessage string) ([]string, error) {
	if path == "" {
		return nil, fmt.Errorf("%s", emptyMessage)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read trusted gateway file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat trusted gateway file: %w", err)
	}
	if info.Size() > MaxTrustedGatewayFileSize {
		return nil, fmt.Errorf("trusted gateway file exceeds %d bytes", MaxTrustedGatewayFileSize)
	}
	scanner := bufio.NewScanner(io.LimitReader(file, MaxTrustedGatewayFileSize+1))
	scanner.Buffer(make([]byte, MaxTrustedGatewayLineSize), MaxTrustedGatewayLineSize)
	fingerprints := make([]string, 0, 16)
	lineCount := 0
	for scanner.Scan() {
		lineCount++
		if lineCount > MaxTrustedGatewayLines {
			return nil, fmt.Errorf("trusted gateway file exceeds %d lines", MaxTrustedGatewayLines)
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fingerprints = append(fingerprints, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read trusted gateway file: %w", err)
	}
	finalInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat trusted gateway file: %w", err)
	}
	if finalInfo.Size() > MaxTrustedGatewayFileSize {
		return nil, fmt.Errorf("trusted gateway file exceeds %d bytes", MaxTrustedGatewayFileSize)
	}
	return fingerprints, nil
}

func loadAuthorizations(path string) (map[string][]string, error) {
	if path == "" {
		return nil, fmt.Errorf("control-server requires -client-authorizations")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read client authorization file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat client authorization file: %w", err)
	}
	if info.Size() > MaxTrustedGatewayFileSize {
		return nil, fmt.Errorf("client authorization file exceeds %d bytes", MaxTrustedGatewayFileSize)
	}
	scanner := bufio.NewScanner(io.LimitReader(file, MaxTrustedGatewayFileSize+1))
	scanner.Buffer(make([]byte, MaxTrustedGatewayLineSize), MaxTrustedGatewayLineSize)
	authorizations := make(map[string][]string)
	lineCount := 0
	for scanner.Scan() {
		lineCount++
		if lineCount > MaxTrustedGatewayLines {
			return nil, fmt.Errorf("client authorization file exceeds %d lines", MaxTrustedGatewayLines)
		}
		parts := strings.Fields(scanner.Text())
		if len(parts) != 2 {
			return nil, fmt.Errorf("client authorization must contain two fingerprints")
		}
		authorizations[parts[0]] = append(authorizations[parts[0]], parts[1])
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read client authorization file: %w", err)
	}
	finalInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat client authorization file: %w", err)
	}
	if finalInfo.Size() > MaxTrustedGatewayFileSize {
		return nil, fmt.Errorf("client authorization file exceeds %d bytes", MaxTrustedGatewayFileSize)
	}
	return authorizations, nil
}
