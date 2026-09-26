package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"runtime"
)

const (
	PrivateKeyFileMode        = 0o600
	MaxChallengeSize          = 4 << 10
	RegistrationRequestIDSize = 16
	RegistrationChallengeSize = 32
)

var (
	ErrInvalidKey       = errors.New("invalid Ed25519 private key")
	ErrInvalidPublicKey = errors.New("invalid Ed25519 public key")
	ErrInvalidChallenge = errors.New("invalid registration challenge")
	ErrInvalidSignature = errors.New("invalid registration signature")
	ErrMalformedKeyFile = errors.New("malformed identity key file")
	ErrInsecureKeyFile  = errors.New("identity key file permissions are too broad")
)

const registrationChallengeDomain = "our-network/gateway-registration/v1\x00"
const clientRegistrationDomain = "our-network/client-registration/v1\x00"

type KeyPair struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
}

func Generate() (*KeyPair, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	return &KeyPair{privateKey: privateKey, publicKey: publicKey}, nil
}

func Load(path string) (*KeyPair, error) {
	if err := validateKeyFilePermissions(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read identity key: %w", err)
	}

	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrMalformedKeyFile
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse identity key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidKey
	}
	return &KeyPair{privateKey: append(ed25519.PrivateKey(nil), privateKey...), publicKey: append(ed25519.PublicKey(nil), publicKey...)}, nil
}

func (keyPair *KeyPair) Save(path string) error {
	if keyPair == nil || len(keyPair.privateKey) != ed25519.PrivateKeySize {
		return ErrInvalidKey
	}
	der, err := x509.MarshalPKCS8PrivateKey(keyPair.privateKey)
	if err != nil {
		return fmt.Errorf("marshal identity key: %w", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, PrivateKeyFileMode)
	if err != nil {
		return fmt.Errorf("open identity key: %w", err)
	}
	createdInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("stat identity key: %w", err)
	}
	keepFile := false
	defer func() {
		if !keepFile {
			_ = file.Close()
			if current, err := os.Lstat(path); err == nil && os.SameFile(createdInfo, current) {
				_ = os.Remove(path)
			}
		}
	}()
	if err := file.Chmod(PrivateKeyFileMode); err != nil {
		return fmt.Errorf("restrict identity key permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write identity key: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close identity key: %w", err)
	}
	keepFile = true
	return nil
}

func (keyPair *KeyPair) PublicKey() ed25519.PublicKey {
	if keyPair == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), keyPair.publicKey...)
}

func (keyPair *KeyPair) Fingerprint() (string, error) {
	if keyPair == nil {
		return "", ErrInvalidPublicKey
	}
	return Fingerprint(keyPair.publicKey)
}

func Fingerprint(publicKey ed25519.PublicKey) (string, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return "", ErrInvalidPublicKey
	}
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:]), nil
}

func RegistrationChallenge(challenge []byte) ([]byte, error) {
	if len(challenge) == 0 || len(challenge) > MaxChallengeSize {
		return nil, ErrInvalidChallenge
	}
	encoded := make([]byte, len(registrationChallengeDomain)+4+len(challenge))
	copy(encoded, registrationChallengeDomain)
	binary.BigEndian.PutUint32(encoded[len(registrationChallengeDomain):], uint32(len(challenge)))
	copy(encoded[len(registrationChallengeDomain)+4:], challenge)
	return encoded, nil
}

func (keyPair *KeyPair) SignRegistrationChallenge(challenge []byte) ([]byte, error) {
	if keyPair == nil || len(keyPair.privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	message, err := RegistrationChallenge(challenge)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(keyPair.privateKey, message), nil
}

func (keyPair *KeyPair) SignRegistrationTranscript(requestID, challenge []byte) ([]byte, error) {
	if keyPair == nil || len(keyPair.privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	transcript, err := RegistrationTranscript(requestID, keyPair.publicKey, challenge)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(keyPair.privateKey, transcript), nil
}

func (keyPair *KeyPair) SignClientRegistrationTranscript(requestID, challenge []byte) ([]byte, error) {
	if keyPair == nil || len(keyPair.privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	transcript, err := registrationTranscriptWithDomain(clientRegistrationDomain, requestID, keyPair.publicKey, challenge)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(keyPair.privateKey, transcript), nil
}

func VerifyRegistrationChallenge(publicKey ed25519.PublicKey, challenge, signature []byte) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	message, err := RegistrationChallenge(challenge)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, message, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func VerifyRegistrationTranscript(publicKey ed25519.PublicKey, requestID, challenge, signature []byte) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	transcript, err := RegistrationTranscript(requestID, publicKey, challenge)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, transcript, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func VerifyClientRegistrationTranscript(publicKey ed25519.PublicKey, requestID, challenge, signature []byte) error {
	if len(publicKey) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	transcript, err := registrationTranscriptWithDomain(clientRegistrationDomain, requestID, publicKey, challenge)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, transcript, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func RegistrationTranscript(requestID []byte, publicKey ed25519.PublicKey, challenge []byte) ([]byte, error) {
	return registrationTranscriptWithDomain(registrationChallengeDomain, requestID, publicKey, challenge)
}

func registrationTranscriptWithDomain(domain string, requestID []byte, publicKey ed25519.PublicKey, challenge []byte) ([]byte, error) {
	if len(requestID) != RegistrationRequestIDSize || len(publicKey) != ed25519.PublicKeySize || len(challenge) != RegistrationChallengeSize {
		return nil, ErrInvalidChallenge
	}
	fingerprint := sha256.Sum256(publicKey)
	transcript := make([]byte, len(domain)+2+len(requestID)+2+len(fingerprint)+4+len(challenge))
	offset := copy(transcript, domain)
	binary.BigEndian.PutUint16(transcript[offset:], uint16(len(requestID)))
	offset += 2
	offset += copy(transcript[offset:], requestID)
	binary.BigEndian.PutUint16(transcript[offset:], uint16(len(fingerprint)))
	offset += 2
	offset += copy(transcript[offset:], fingerprint[:])
	binary.BigEndian.PutUint32(transcript[offset:], uint32(len(challenge)))
	offset += 4
	copy(transcript[offset:], challenge)
	return transcript, nil
}

func validateKeyFilePermissions(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat identity key: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return ErrInsecureKeyFile
	}
	return nil
}
