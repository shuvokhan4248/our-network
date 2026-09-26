package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/shuvokhan4248/our-network/internal/control"
	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func TestAgentHeartbeatAndGracefulShutdown(t *testing.T) {
	serverConfig, clientConfig := testTLSConfigs(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer connection.Close()
		serverDone <- transport.ServeConnection(connection, nil)
	}()

	agent, err := New(Config{
		ServerAddress:     listener.Addr().String(),
		TLSConfig:         clientConfig,
		HeartbeatInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	if err := agent.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	_, err := New(Config{})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("got %v, want ErrInvalidConfig", err)
	}
}

func TestAgentRegistersBeforeHeartbeat(t *testing.T) {
	serverConfig, clientConfig := testTLSConfigs(t)
	keyPair, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := keyPair.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := control.NewRegistry([]string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	server, err := control.NewServer(registry, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener, err := transport.NewTLSListener(listener, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsListener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.ServeListener(ctx, tlsListener) }()

	agent, err := New(Config{
		ServerAddress:       tlsListener.Addr().String(),
		TLSConfig:           clientConfig,
		HeartbeatInterval:   time.Millisecond,
		Identity:            keyPair,
		RegistrationTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentContext, stopAgent := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stopAgent()
	if err := agent.Run(agentContext); err != nil {
		t.Fatal(err)
	}
	cleanupDeadline := time.Now().Add(time.Second)
	for registry.IsRegistered(fingerprint) && time.Now().Before(cleanupDeadline) {
		time.Sleep(time.Millisecond)
	}
	if registry.IsRegistered(fingerprint) {
		t.Fatal("gateway remained registered after graceful shutdown")
	}
	cancel()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestAgentCancellationInterruptsRegistration(t *testing.T) {
	serverConfig, clientConfig := testTLSConfigs(t)
	keyPair, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener, err := transport.NewTLSListener(listener, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsListener.Close()
	serverDone := make(chan error, 1)
	go func() {
		connection, err := tlsListener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		tlsConnection, ok := connection.(*tls.Conn)
		if !ok {
			serverDone <- errors.New("accepted connection is not TLS")
			return
		}
		if err := tlsConnection.Handshake(); err != nil {
			serverDone <- err
			return
		}
		_, err = io.Copy(io.Discard, tlsConnection)
		serverDone <- err
		_ = connection.Close()
	}()

	agent, err := New(Config{
		ServerAddress:       tlsListener.Addr().String(),
		TLSConfig:           clientConfig,
		HeartbeatInterval:   time.Second,
		Identity:            keyPair,
		RegistrationTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = agent.Run(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context deadline exceeded", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("registration cancellation took too long")
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	certificateTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, certificateTemplate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certificatePEM) {
		t.Fatal("failed to add test certificate to pool")
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
	}
}
