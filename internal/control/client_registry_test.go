package control

import (
	"errors"
	"net"
	"testing"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

func TestClientRegistryAuthorizationAndStaleCleanup(t *testing.T) {
	clientKey, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	gatewayKey, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	clientFingerprint, err := clientKey.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	gatewayFingerprint, err := gatewayKey.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewClientRegistry([]string{clientFingerprint}, map[string][]string{clientFingerprint: {gatewayFingerprint}})
	if err != nil {
		t.Fatal(err)
	}
	if !registry.IsAuthorized(clientFingerprint, gatewayFingerprint) {
		t.Fatal("authorization was not recorded")
	}

	publicKey := clientKey.PublicKey()
	oldServer, oldClient := net.Pipe()
	newServer, newClient := net.Pipe()
	defer oldServer.Close()
	defer oldClient.Close()
	defer newServer.Close()
	defer newClient.Close()
	oldSession := transport.NewSession(oldServer)
	newSession := transport.NewSession(newServer)
	_, err = registry.BeginRegistration(publicKey, oldSession)
	if err != nil {
		t.Fatal(err)
	}
	newRegistration, err := registry.BeginRegistration(publicKey, newSession)
	if err != nil {
		t.Fatal(err)
	}
	if newRegistration.previous == nil || newRegistration.previous.Session != oldSession {
		t.Fatal("duplicate client replacement lost previous session")
	}
	registry.Unregister(newRegistration.fingerprint, oldSession)
	if !registry.IsRegistered(newRegistration.fingerprint) {
		t.Fatal("stale cleanup removed new client")
	}
	registry.RollbackRegistration(newRegistration)
	if !registry.IsRegistered(newRegistration.fingerprint) {
		t.Fatal("rollback removed previous client incorrectly")
	}
}

func TestClientRegistryRejectsUnknownClient(t *testing.T) {
	key, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewClientRegistry(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	_, err = registry.BeginRegistration(key.PublicKey(), transport.NewSession(server))
	if !errors.Is(err, ErrClientNotTrusted) {
		t.Fatalf("got %v, want ErrClientNotTrusted", err)
	}
}
