package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenerateSaveLoadRoundTrip(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "gateway-key.pem")
	if err := keyPair.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.PublicKey(keyPair.PublicKey()).Equal(loaded.PublicKey()) {
		t.Fatal("loaded public key does not match generated key")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != PrivateKeyFileMode {
		t.Fatalf("key file permissions are %o, want %o", info.Mode().Perm(), PrivateKeyFileMode)
	}
}

func TestSaveDoesNotOverwriteExistingFile(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "gateway-key.pem")
	original := []byte("existing private key material")
	if err := os.WriteFile(path, original, PrivateKeyFileMode); err != nil {
		t.Fatal(err)
	}
	if err := keyPair.Save(path); err == nil {
		t.Fatal("Save overwrote an existing key file")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("existing file changed from %q to %q", original, got)
	}
}

func TestSaveRejectsExistingSymlink(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	path := filepath.Join(directory, "gateway-key.pem")
	original := []byte("symlink target remains unchanged")
	if err := os.WriteFile(target, original, PrivateKeyFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := keyPair.Save(path); err == nil {
		t.Fatal("Save followed and overwrote an existing symlink")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("symlink target changed from %q to %q", original, got)
	}
}

func TestFingerprintStability(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	first, err := keyPair.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Fingerprint(keyPair.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("fingerprint changed: %q != %q", first, second)
	}
}

func TestRegistrationChallengeSignature(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	challenge := []byte("registration nonce")
	signature, err := keyPair.SignRegistrationChallenge(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRegistrationChallenge(keyPair.PublicKey(), challenge, signature); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationChallengeRejectsInvalidSignature(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := keyPair.SignRegistrationChallenge([]byte("registration nonce"))
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	if err := VerifyRegistrationChallenge(keyPair.PublicKey(), []byte("registration nonce"), signature); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("got %v, want ErrInvalidSignature", err)
	}
	if err := VerifyRegistrationChallenge(keyPair.PublicKey(), []byte("different nonce"), signature); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("got %v, want ErrInvalidSignature", err)
	}
}

func TestRegistrationTranscriptBindsRequestAndPublicKey(t *testing.T) {
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	requestID := make([]byte, RegistrationRequestIDSize)
	requestID[0] = 1
	challenge := make([]byte, RegistrationChallengeSize)
	challenge[0] = 2
	signature, err := keyPair.SignRegistrationTranscript(requestID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRegistrationTranscript(keyPair.PublicKey(), requestID, challenge, signature); err != nil {
		t.Fatal(err)
	}
	requestID[0] = 3
	if err := VerifyRegistrationTranscript(keyPair.PublicKey(), requestID, challenge, signature); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("got %v, want ErrInvalidSignature", err)
	}
}

func TestLoadRejectsMalformedKeyMaterial(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "not PEM", data: []byte("not a key")},
		{name: "wrong PEM type", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a certificate")})},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bad-key.pem")
			if err := os.WriteFile(path, test.data, PrivateKeyFileMode); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("Load accepted malformed key material")
			}
		})
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wrong-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}), PrivateKeyFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("got %v, want ErrInvalidKey", err)
	}
}

func TestLoadRejectsBroadPermissionsOnPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not authoritative on Windows")
	}
	keyPair, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gateway-key.pem")
	if err := keyPair.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrInsecureKeyFile) {
		t.Fatalf("got %v, want ErrInsecureKeyFile", err)
	}
}

func TestRegistrationChallengeBounds(t *testing.T) {
	if _, err := RegistrationChallenge(nil); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("got %v, want ErrInvalidChallenge", err)
	}
	if _, err := RegistrationChallenge(make([]byte, MaxChallengeSize+1)); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("got %v, want ErrInvalidChallenge", err)
	}
}
