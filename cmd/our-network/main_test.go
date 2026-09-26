package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTrustedFingerprintsBoundsInput(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "oversized file", data: strings.Repeat("a", MaxTrustedGatewayFileSize+1)},
		{name: "oversized line", data: strings.Repeat("a", MaxTrustedGatewayLineSize+1)},
		{name: "too many lines", data: strings.Repeat("a\n", MaxTrustedGatewayLines+1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "trusted.txt")
			if err := os.WriteFile(path, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadTrustedFingerprints(path); err == nil {
				t.Fatal("accepted oversized allowlist input")
			}
		})
	}
}
