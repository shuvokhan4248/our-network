package control

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

var (
	ErrInvalidAllowlist     = errors.New("invalid trusted gateway allowlist")
	ErrGatewayNotTrusted    = errors.New("gateway public key is not trusted")
	ErrGatewayNotRegistered = errors.New("gateway is not registered")
)

type Gateway struct {
	Fingerprint string
	PublicKey   ed25519.PublicKey
	Session     *transport.Session
}

type Registry struct {
	mu       sync.RWMutex
	trusted  map[string]struct{}
	gateways map[string]*Gateway
}

type Registration struct {
	fingerprint string
	current     *transport.Session
	previous    *Gateway
}

func NewRegistry(trustedFingerprints []string) (*Registry, error) {
	trusted := make(map[string]struct{}, len(trustedFingerprints))
	for _, fingerprint := range trustedFingerprints {
		if !validFingerprint(fingerprint) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidAllowlist, fingerprint)
		}
		if _, exists := trusted[fingerprint]; exists {
			return nil, fmt.Errorf("%w: duplicate fingerprint", ErrInvalidAllowlist)
		}
		trusted[fingerprint] = struct{}{}
	}
	return &Registry{trusted: trusted, gateways: make(map[string]*Gateway)}, nil
}

func (registry *Registry) Register(publicKey ed25519.PublicKey, session *transport.Session) (*transport.Session, string, error) {
	registration, err := registry.BeginRegistration(publicKey, session)
	if err != nil {
		return nil, "", err
	}
	if registration.previous == nil {
		return nil, registration.fingerprint, nil
	}
	return registration.previous.Session, registration.fingerprint, nil
}

func (registry *Registry) BeginRegistration(publicKey ed25519.PublicKey, session *transport.Session) (*Registration, error) {
	if len(publicKey) != ed25519.PublicKeySize || session == nil {
		return nil, ErrGatewayNotTrusted
	}
	fingerprint, err := identity.Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, trusted := registry.trusted[fingerprint]; !trusted {
		return nil, ErrGatewayNotTrusted
	}
	old := registry.gateways[fingerprint]
	registry.gateways[fingerprint] = &Gateway{
		Fingerprint: fingerprint,
		PublicKey:   append(ed25519.PublicKey(nil), publicKey...),
		Session:     session,
	}
	return &Registration{fingerprint: fingerprint, current: session, previous: old}, nil
}

func (registry *Registry) RollbackRegistration(registration *Registration) {
	if registration == nil {
		return
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, exists := registry.gateways[registration.fingerprint]
	if !exists || current.Session != registration.current {
		return
	}
	if registration.previous == nil {
		delete(registry.gateways, registration.fingerprint)
		return
	}
	registry.gateways[registration.fingerprint] = registration.previous
}

func (registry *Registry) Unregister(fingerprint string, session *transport.Session) error {
	if !validFingerprint(fingerprint) || session == nil {
		return ErrGatewayNotRegistered
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	gateway, exists := registry.gateways[fingerprint]
	if !exists || gateway.Session != session {
		return ErrGatewayNotRegistered
	}
	delete(registry.gateways, fingerprint)
	return nil
}

func (registry *Registry) IsRegistered(fingerprint string) bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, exists := registry.gateways[fingerprint]
	return exists
}

func (registry *Registry) IsTrusted(fingerprint string) bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, trusted := registry.trusted[fingerprint]
	return trusted
}

func validFingerprint(fingerprint string) bool {
	if len(fingerprint) != sha256FingerprintSize || fingerprint != strings.ToLower(fingerprint) {
		return false
	}
	_, err := hex.DecodeString(fingerprint)
	return err == nil
}

const sha256FingerprintSize = 64
