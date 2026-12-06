package encryption

import (
	"bytes"
	"strings"
	"testing"
)

func TestEncryptDecrypt(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{"Empty", ""},
		{"Short", "Hello"},
		{"Long", "This is a longer text to encrypt and decrypt"},
	}

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encrypted, err := EncryptText(tt.text, key)
			if tt.text == "" {
				if err == nil {
					t.Error("Expected error for empty text, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("EncryptText() error = %v", err)
			}

			decrypted, err := DecryptText(encrypted, key)
			if err != nil {
				t.Fatalf("DecryptText() error = %v", err)
			}

			if decrypted != tt.text {
				t.Errorf("DecryptText() = %v, want %v", decrypted, tt.text)
			}
		})
	}
}

func TestInvalidKey(t *testing.T) {
	validKey := make([]byte, 32)
	ciphertext, err := EncryptText("Test text", validKey)
	if err != nil {
		t.Fatalf("EncryptText() with valid key error = %v", err)
	}

	for _, keyLen := range []int{0, 16, 24, 31, 33} {
		invalidKey := make([]byte, keyLen)

		_, err := EncryptText("Test text", invalidKey)
		if err == nil {
			t.Fatalf("EncryptText(%d-byte key): expected error, got nil", keyLen)
		}
		if !strings.Contains(err.Error(), "encryption key must have 32 bytes") {
			t.Errorf("EncryptText(%d-byte key): unexpected error %q", keyLen, err.Error())
		}

		// Pass a real ciphertext (>= nonce size) so AES-128/AES-192 keys are rejected by the
		// 32-byte check rather than falling through to a nonce-length or GCM-open error.
		_, err = DecryptText(ciphertext, invalidKey)
		if err == nil {
			t.Fatalf("DecryptText(%d-byte key): expected error, got nil", keyLen)
		}
		if !strings.Contains(err.Error(), "encryption key must have 32 bytes") {
			t.Errorf("DecryptText(%d-byte key): unexpected error %q", keyLen, err.Error())
		}
	}
}

func TestDecryptInvalidText(t *testing.T) {
	key := make([]byte, 32)
	ciphertext, err := EncryptText("Test text", key)
	if err != nil {
		t.Fatalf("EncryptText() error = %v", err)
	}
	tampered := append([]byte(nil), ciphertext...)
	tampered[len(tampered)-1] ^= 0xff

	tests := []struct {
		name        string
		input       []byte
		wantContain string
	}{
		{"nil input", nil, "encrypted text is empty"},
		{"empty input", []byte{}, "encrypted text is empty"},
		{"single byte", []byte{0x01}, "encrypted text is too short"},
		{"one byte below nonce size", make([]byte, 11), "encrypted text is too short"},
		// Exactly 12 bytes is the GCM nonce with empty ciphertext: it passes the length guard
		// and fails GCM authentication, not the short-input check.
		{"exact nonce size fails authentication", make([]byte, 12), "message authentication failed"},
		{"tampered ciphertext", tampered, "message authentication failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecryptText(tt.input, key)
			if err == nil {
				t.Fatalf("DecryptText(%s): expected error, got nil", tt.name)
			}
			if !strings.Contains(err.Error(), tt.wantContain) {
				t.Errorf("DecryptText(%s): error = %q, want substring %q", tt.name, err.Error(), tt.wantContain)
			}
		})
	}
}

func TestEncryptDifferentResults(t *testing.T) {
	text := "Test text"
	key := make([]byte, 32)

	encrypted1, err := EncryptText(text, key)
	if err != nil {
		t.Fatalf("first EncryptText() error = %v", err)
	}
	encrypted2, err := EncryptText(text, key)
	if err != nil {
		t.Fatalf("second EncryptText() error = %v", err)
	}

	if bytes.Equal(encrypted1, encrypted2) {
		t.Error("Encrypted results should be different due to random nonce")
	}

	for i, enc := range [][]byte{encrypted1, encrypted2} {
		got, err := DecryptText(enc, key)
		if err != nil {
			t.Fatalf("DecryptText(encrypted%d) error = %v", i+1, err)
		}
		if got != text {
			t.Errorf("DecryptText(encrypted%d) = %q, want %q", i+1, got, text)
		}
	}
}
