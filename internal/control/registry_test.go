package control

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func TestRegistryRequiresTrustedFingerprint(t *testing.T) {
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
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	old, registeredFingerprint, err := registry.Register(keyPair.PublicKey(), transport.NewSession(server))
	if err != nil {
		t.Fatal(err)
	}
	if old != nil || registeredFingerprint != fingerprint || !registry.IsRegistered(fingerprint) {
		t.Fatal("trusted gateway was not registered")
	}
}

func TestRegistryRejectsUnknownKeyAndMalformedAllowlist(t *testing.T) {
	keyPair, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry(nil)
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	if _, _, err := registry.Register(keyPair.PublicKey(), transport.NewSession(server)); !errors.Is(err, ErrGatewayNotTrusted) {
		t.Fatalf("got %v, want ErrGatewayNotTrusted", err)
	}
	if _, err := NewRegistry([]string{"not-a-fingerprint"}); !errors.Is(err, ErrInvalidAllowlist) {
		t.Fatalf("got %v, want ErrInvalidAllowlist", err)
	}
}

func TestRegistryReplacementAndSessionSafeCleanup(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.Fingerprint(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	oldServer, oldClient := net.Pipe()
	newServer, newClient := net.Pipe()
	defer oldServer.Close()
	defer oldClient.Close()
	defer newServer.Close()
	defer newClient.Close()
	oldSession := transport.NewSession(oldServer)
	newSession := transport.NewSession(newServer)

	if _, _, err := registry.Register(publicKey, oldSession); err != nil {
		t.Fatal(err)
	}
	replaced, _, err := registry.Register(publicKey, newSession)
	if err != nil {
		t.Fatal(err)
	}
	if replaced != oldSession {
		t.Fatal("replacement did not return old session")
	}
	if err := registry.Unregister(fingerprint, oldSession); !errors.Is(err, ErrGatewayNotRegistered) {
		t.Fatalf("old cleanup got %v, want ErrGatewayNotRegistered", err)
	}
	if !registry.IsRegistered(fingerprint) {
		t.Fatal("old cleanup removed new session")
	}
	if err := registry.Unregister(fingerprint, newSession); err != nil {
		t.Fatal(err)
	}
	if registry.IsRegistered(fingerprint) {
		t.Fatal("new session cleanup did not remove gateway")
	}
}

func TestRegistryConcurrentReplacement(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.Fingerprint(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewRegistry([]string{fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	const count = 8
	sessions := make([]*transport.Session, count)
	clients := make([]net.Conn, count)
	for index := range sessions {
		server, client := net.Pipe()
		sessions[index] = transport.NewSession(server)
		clients[index] = client
		defer server.Close()
		defer client.Close()
	}
	start := make(chan struct{})
	errorsFound := make(chan error, count)
	var waitGroup sync.WaitGroup
	for _, session := range sessions {
		waitGroup.Add(1)
		go func(session *transport.Session) {
			defer waitGroup.Done()
			<-start
			_, _, err := registry.Register(publicKey, session)
			errorsFound <- err
		}(session)
	}
	close(start)
	waitGroup.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !registry.IsRegistered(fingerprint) {
		t.Fatal("concurrent replacement left gateway unregistered")
	}
}
