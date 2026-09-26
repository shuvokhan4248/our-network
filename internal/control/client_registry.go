package control

import (
	"crypto/ed25519"
	"fmt"
	"sync"

	"github.com/shuvokhan4248/our-network/internal/identity"
	"github.com/shuvokhan4248/our-network/internal/transport"
)

var ErrClientNotTrusted = fmt.Errorf("client public key is not trusted")
var ErrAssociationUnauthorized = fmt.Errorf("client is not authorized for gateway")

type ClientRegistry struct {
	mu             sync.RWMutex
	trusted        map[string]struct{}
	authorizations map[string]map[string]struct{}
	clients        map[string]*Client
}

type Client struct {
	Fingerprint string
	PublicKey   ed25519.PublicKey
	Session     *transport.Session
}

type ClientRegistration struct {
	fingerprint string
	current     *transport.Session
	previous    *Client
}

func NewClientRegistry(trusted []string, authorizations map[string][]string) (*ClientRegistry, error) {
	trustedSet := make(map[string]struct{}, len(trusted))
	for _, fingerprint := range trusted {
		if !validFingerprint(fingerprint) {
			return nil, fmt.Errorf("%w: malformed fingerprint", ErrInvalidAllowlist)
		}
		if _, exists := trustedSet[fingerprint]; exists {
			return nil, fmt.Errorf("%w: duplicate fingerprint", ErrInvalidAllowlist)
		}
		trustedSet[fingerprint] = struct{}{}
	}
	allowed := make(map[string]map[string]struct{}, len(authorizations))
	for clientFingerprint, gateways := range authorizations {
		if _, trusted := trustedSet[clientFingerprint]; !trusted {
			return nil, fmt.Errorf("%w: authorization for untrusted client", ErrInvalidAllowlist)
		}
		set := make(map[string]struct{}, len(gateways))
		for _, gatewayFingerprint := range gateways {
			if !validFingerprint(gatewayFingerprint) {
				return nil, fmt.Errorf("%w: malformed gateway authorization", ErrInvalidAllowlist)
			}
			set[gatewayFingerprint] = struct{}{}
		}
		allowed[clientFingerprint] = set
	}
	return &ClientRegistry{trusted: trustedSet, authorizations: allowed, clients: make(map[string]*Client)}, nil
}

func (registry *ClientRegistry) IsTrusted(fingerprint string) bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, ok := registry.trusted[fingerprint]
	return ok
}

func (registry *ClientRegistry) IsAuthorized(clientFingerprint, gatewayFingerprint string) bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	gateways, ok := registry.authorizations[clientFingerprint]
	if !ok {
		return false
	}
	_, ok = gateways[gatewayFingerprint]
	return ok
}

func (registry *ClientRegistry) BeginRegistration(publicKey ed25519.PublicKey, session *transport.Session) (*ClientRegistration, error) {
	if len(publicKey) != ed25519.PublicKeySize || session == nil {
		return nil, ErrClientNotTrusted
	}
	fingerprint, err := identity.Fingerprint(publicKey)
	if err != nil {
		return nil, err
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if _, ok := registry.trusted[fingerprint]; !ok {
		return nil, ErrClientNotTrusted
	}
	previous := registry.clients[fingerprint]
	registry.clients[fingerprint] = &Client{Fingerprint: fingerprint, PublicKey: append(ed25519.PublicKey(nil), publicKey...), Session: session}
	return &ClientRegistration{fingerprint: fingerprint, current: session, previous: previous}, nil
}

func (registry *ClientRegistry) RollbackRegistration(registration *ClientRegistration) {
	if registration == nil {
		return
	}
	registry.mu.Lock()
	defer registry.mu.Unlock()
	current, ok := registry.clients[registration.fingerprint]
	if !ok || current.Session != registration.current {
		return
	}
	if registration.previous == nil {
		delete(registry.clients, registration.fingerprint)
		return
	}
	registry.clients[registration.fingerprint] = registration.previous
}

func (registry *ClientRegistry) Unregister(fingerprint string, session *transport.Session) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	client, ok := registry.clients[fingerprint]
	if ok && client.Session == session {
		delete(registry.clients, fingerprint)
	}
}

func (registry *ClientRegistry) IsRegistered(fingerprint string) bool {
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	_, ok := registry.clients[fingerprint]
	return ok
}
