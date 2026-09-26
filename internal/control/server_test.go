package control

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	clientagent "github.com/shuvokhan4248/our-network/internal/client"
	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/protocol"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func TestServerRegistersMultipleGatewaysAndCleansUp(t *testing.T) {
	first, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	second, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	firstFingerprint, err := first.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	secondFingerprint, err := second.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{firstFingerprint, secondFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	_, clientTLS := startTestServer(t, registry)

	firstSession, firstResponse := registerClient(t, serverAddress(t), clientTLS, first, false)
	if !firstResponse.Accepted || !registry.IsRegistered(firstFingerprint) {
		t.Fatal("first gateway was not registered")
	}
	secondSession, secondResponse := registerClient(t, serverAddress(t), clientTLS, second, false)
	if !secondResponse.Accepted || !registry.IsRegistered(secondFingerprint) {
		t.Fatal("second gateway was not registered")
	}
	if err := firstSession.Close(); err != nil {
		t.Fatal(err)
	}
	if err := secondSession.Close(); err != nil {
		t.Fatal(err)
	}
	waitForUnregistered(t, registry, firstFingerprint)
	waitForUnregistered(t, registry, secondFingerprint)
}

func TestServerRejectsUnknownKey(t *testing.T) {
	trusted, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	trustedFingerprint, err := trusted.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{trustedFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	_, clientTLS := startTestServer(t, registry)

	session, response := registerClient(t, serverAddress(t), clientTLS, unknown, false)
	defer session.Close()
	if response.Accepted || response.Detail == "" {
		t.Fatalf("unknown gateway response: %#v", response)
	}
}

func TestServerRejectsInvalidSignature(t *testing.T) {
	keyPair, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := keyPair.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	_, clientTLS := startTestServer(t, registry)

	session, response := registerClient(t, serverAddress(t), clientTLS, keyPair, true)
	defer session.Close()
	if response.Accepted || registry.IsRegistered(fingerprint) {
		t.Fatal("invalid signature was accepted")
	}
}

func TestServerRejectsMalformedRegistration(t *testing.T) {
	registry, err := NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, clientTLS := startTestServer(t, registry)
	session, err := transport.Dial(serverAddress(t), clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterRequest, []byte{1})); err != nil {
		t.Fatal(err)
	}
	_ = session.Close()
}

func TestServerAuthenticatesClientAndAuthorizesAssociation(t *testing.T) {
	gatewayKey, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	gatewayFingerprint, err := gatewayKey.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	clientFingerprint, err := clientKey.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	gatewayRegistry, err := NewRegistry([]string{gatewayFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer, gatewayPeer := net.Pipe()
	defer gatewayServer.Close()
	defer gatewayPeer.Close()
	if _, _, err := gatewayRegistry.Register(gatewayKey.PublicKey(), transport.NewSession(gatewayServer)); err != nil {
		t.Fatal(err)
	}
	clientRegistry, err := NewClientRegistry([]string{clientFingerprint}, map[string][]string{clientFingerprint: []string{gatewayFingerprint}})
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, clientTLS := testTLSConfigs(t)
	server, err := NewServerWithRegistries(gatewayRegistry, clientRegistry, serverConfig, ServerConfig{RegistrationTimeout: time.Second, RegisteredReadTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := transport.NewTLSListener(rawListener, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.ServeListener(ctx, listener) }()
	agent, err := clientagent.New(clientagent.Config{ServerAddress: listener.Addr().String(), TLSConfig: clientTLS, Identity: clientKey, Gateway: gatewayFingerprint, Timeout: time.Second, HeartbeatInterval: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	clientContext, clientCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer clientCancel()
	result, err := agent.Run(clientContext)
	if err != nil {
		t.Fatal(err)
	}
	if result.GatewayFingerprint != gatewayFingerprint {
		t.Fatalf("got %q, want %q", result.GatewayFingerprint, gatewayFingerprint)
	}
	cancel()
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestServerRejectsUnknownAndUnauthorizedClients(t *testing.T) {
	trustedClient, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	unknownClient, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	gatewayKey, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	clientFingerprint, err := trustedClient.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	gatewayFingerprint, err := gatewayKey.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	gatewayRegistry, err := NewRegistry([]string{gatewayFingerprint})
	if err != nil {
		t.Fatal(err)
	}
	gatewayServer, gatewayPeer := net.Pipe()
	defer gatewayServer.Close()
	defer gatewayPeer.Close()
	if _, _, err := gatewayRegistry.Register(gatewayKey.PublicKey(), transport.NewSession(gatewayServer)); err != nil {
		t.Fatal(err)
	}
	clientRegistry, err := NewClientRegistry([]string{clientFingerprint}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, clientTLS := testTLSConfigs(t)
	server, err := NewServerWithRegistries(gatewayRegistry, clientRegistry, serverConfig, ServerConfig{RegistrationTimeout: time.Second, RegisteredReadTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := transport.NewTLSListener(rawListener, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer listener.Close()
	go func() { _ = server.ServeListener(ctx, listener) }()
	unknown, err := clientagent.New(clientagent.Config{ServerAddress: listener.Addr().String(), TLSConfig: clientTLS, Identity: unknownClient, Gateway: gatewayFingerprint, Timeout: time.Second, HeartbeatInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknown.Run(context.Background()); err == nil {
		t.Fatal("unknown client was accepted")
	}
	unauthorized, err := clientagent.New(clientagent.Config{ServerAddress: listener.Addr().String(), TLSConfig: clientTLS, Identity: trustedClient, Gateway: gatewayFingerprint, Timeout: time.Second, HeartbeatInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unauthorized.Run(context.Background()); err == nil {
		t.Fatal("unauthorized association was accepted")
	}
}

func TestServerRejectsPlainListenerBeforeAccepting(t *testing.T) {
	registry, err := NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, _ := testTLSConfigs(t)
	server, err := NewServer(registry, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := server.ServeListener(context.Background(), listener); !errors.Is(err, ErrTLSListenerRequired) {
		t.Fatalf("got %v, want ErrTLSListenerRequired", err)
	}
}

func TestServerRejectsForgedTLSListenerWithoutInvokingHandler(t *testing.T) {
	registry, err := NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig, _ := testTLSConfigs(t)
	server, err := NewServer(registry, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.ServeListener(context.Background(), &transport.TLSListener{}); !errors.Is(err, ErrTLSListenerRequired) {
		t.Fatalf("got %v, want ErrTLSListenerRequired", err)
	}
}

func TestRegistrationAcknowledgementFailureRestoresPreviousSession(t *testing.T) {
	keyPair, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := keyPair.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	oldServer, oldClient := net.Pipe()
	defer oldServer.Close()
	defer oldClient.Close()
	oldSession := transport.NewSession(oldServer)
	if _, _, err := registry.Register(keyPair.PublicKey(), oldSession); err != nil {
		t.Fatal(err)
	}
	serverConfig, _ := testTLSConfigs(t)
	server, err := NewServer(registry, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	newServer, newClient := net.Pipe()
	result := make(chan error, 1)
	go func() { result <- server.handleSession(transport.NewSession(newServer)) }()
	clientSession := transport.NewSession(newClient)
	requestID := [protocol.RegistrationRequestIDSize]byte{1}
	requestPayload, err := protocol.EncodeGatewayRegisterRequest(protocol.GatewayRegisterRequest{RequestID: requestID, PublicKey: keyPair.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientSession.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterRequest, requestPayload)); err != nil {
		t.Fatal(err)
	}
	challengeMessage, err := clientSession.Receive()
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := protocol.DecodeGatewayRegisterChallenge(challengeMessage.Payload)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := keyPair.SignRegistrationTranscript(requestID[:], challenge.Challenge[:])
	if err != nil {
		t.Fatal(err)
	}
	proof := protocol.GatewayRegisterProof{RequestID: requestID}
	copy(proof.Signature[:], signature)
	proofPayload, err := protocol.EncodeGatewayRegisterProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientSession.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterProof, proofPayload)); err != nil {
		t.Fatal(err)
	}
	if err := clientSession.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("expected acknowledgement failure")
	}
	if !registry.IsRegistered(fingerprint) {
		t.Fatal("previous gateway session was removed after acknowledgement failure")
	}
	if err := registry.Unregister(fingerprint, oldSession); err != nil {
		t.Fatal(err)
	}
}

func startTestServer(t *testing.T, registry *Registry) (*Server, *tls.Config) {
	t.Helper()
	serverConfig, clientConfig := testTLSConfigs(t)
	server, err := NewServer(registry, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := transport.NewTLSListener(rawListener, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	serverContext, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
	})
	go func() {
		_ = server.ServeListener(serverContext, listener)
	}()
	serverAddressValue = address
	return server, clientConfig
}

var serverAddressValue string

func serverAddress(t *testing.T) string {
	t.Helper()
	if serverAddressValue == "" {
		t.Fatal("test server address is unavailable")
	}
	return serverAddressValue
}

func registerClient(t *testing.T, address string, config *tls.Config, keyPair *identity.KeyPair, invalidSignature bool) (*transport.Session, protocol.GatewayRegisterResponse) {
	t.Helper()
	session, err := transport.Dial(address, config)
	if err != nil {
		t.Fatal(err)
	}
	var requestID [protocol.RegistrationRequestIDSize]byte
	requestID[0] = byte(time.Now().UnixNano())
	requestPayload, err := protocol.EncodeGatewayRegisterRequest(protocol.GatewayRegisterRequest{RequestID: requestID, PublicKey: keyPair.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterRequest, requestPayload)); err != nil {
		t.Fatal(err)
	}
	challengeMessage, err := session.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if challengeMessage.Type == protocol.MessageTypeGatewayRegisterResponse {
		response, err := protocol.DecodeGatewayRegisterResponse(challengeMessage.Payload)
		if err != nil {
			t.Fatal(err)
		}
		return session, response
	}
	if challengeMessage.Type != protocol.MessageTypeGatewayRegisterChallenge {
		t.Fatal("server did not issue a challenge or rejection")
	}
	challenge, err := protocol.DecodeGatewayRegisterChallenge(challengeMessage.Payload)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := keyPair.SignRegistrationTranscript(requestID[:], challenge.Challenge[:])
	if err != nil {
		t.Fatal(err)
	}
	if invalidSignature {
		signature[0] ^= 1
	}
	var proof protocol.GatewayRegisterProof
	proof.RequestID = requestID
	copy(proof.Signature[:], signature)
	proofPayload, err := protocol.EncodeGatewayRegisterProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Send(protocol.NewMessage(protocol.MessageTypeGatewayRegisterProof, proofPayload)); err != nil {
		t.Fatal(err)
	}
	responseMessage, err := session.Receive()
	if err != nil {
		t.Fatal(err)
	}
	response, err := protocol.DecodeGatewayRegisterResponse(responseMessage.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return session, response
}

func waitForUnregistered(t *testing.T, registry *Registry, fingerprint string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !registry.IsRegistered(fingerprint) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("gateway %s remained registered", fingerprint)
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
	template := &x509.Certificate{SerialNumber: serialNumber, Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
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
	pool.AppendCertsFromPEM(certificatePEM)
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}, &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
}
