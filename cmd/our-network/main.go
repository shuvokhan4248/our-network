package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/shuvokhan4248/our-network/internal/gateway"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func main() {
	mode := flag.String("mode", "server", "run as server or client")
	address := flag.String("address", transport.DefaultAddress, "TCP address to listen on or connect to")
	message := flag.String("message", "hello from our-network client", "message sent by the client")
	certificate := flag.String("cert", "", "server certificate PEM file")
	key := flag.String("key", "", "server private key PEM file")
	ca := flag.String("ca", "", "client trusted CA certificate PEM file")
	serverName := flag.String("server-name", "localhost", "expected server certificate name")
	heartbeatInterval := flag.Duration("heartbeat-interval", gateway.DefaultHeartbeatInterval, "gateway heartbeat interval")
	flag.Parse()

	switch *mode {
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
	case "gateway":
		config, err := loadClientTLSConfig(*ca, *serverName)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		agent, err := gateway.New(gateway.Config{
			ServerAddress:     *address,
			TLSConfig:         config,
			HeartbeatInterval: *heartbeatInterval,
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
	default:
		fmt.Fprintf(os.Stderr, "unsupported mode %q: use server, client, or gateway\n", *mode)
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
