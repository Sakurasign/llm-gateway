package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const (
	legacyKeySize          = 32
	legacyNonceSize        = 12
	legacyKeyDerivationMsg = "llm-gateway/config-encryption/v1"
)

func newLegacyCipher(configKey, jwtSecret string) (cipher.AEAD, error) {
	key, err := deriveLegacyKey(configKey, jwtSecret)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("legacy crypto: init AES cipher failed")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("legacy crypto: init GCM cipher failed")
	}
	return aead, nil
}

func deriveLegacyKey(configKey, jwtSecret string) ([]byte, error) {
	if trimmed := strings.TrimSpace(configKey); trimmed != "" {
		enc := base64.RawStdEncoding
		if strings.ContainsRune(trimmed, '=') {
			enc = base64.StdEncoding
		}
		key, err := enc.DecodeString(trimmed)
		if err != nil {
			return nil, errors.New("legacy crypto: invalid base64 config key")
		}
		if len(key) != legacyKeySize {
			return nil, errors.New("legacy crypto: config key must decode to 32 bytes")
		}
		return key, nil
	}
	if strings.TrimSpace(jwtSecret) == "" {
		return nil, errors.New("legacy crypto: config key or jwt secret required")
	}
	mac := hmac.New(sha256.New, []byte(jwtSecret))
	_, _ = mac.Write([]byte(legacyKeyDerivationMsg))
	return mac.Sum(nil), nil
}

func decryptLegacy(aead cipher.AEAD, blob []byte, scope string) (string, error) {
	if aead == nil {
		return "", errors.New("legacy crypto: nil cipher")
	}
	if aead.NonceSize() != legacyNonceSize || len(blob) < legacyNonceSize+aead.Overhead() {
		return "", errors.New("legacy crypto: invalid or truncated encrypted blob")
	}
	plaintext, err := aead.Open(nil, blob[:legacyNonceSize], blob[legacyNonceSize:], []byte(scope))
	if err != nil {
		return "", errors.New("legacy crypto: decrypt failed")
	}
	return string(plaintext), nil
}
