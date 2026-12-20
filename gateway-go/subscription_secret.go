package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
)

func subscriptionAAD(provider, identity string) []byte {
	return []byte("sakura-subscription-v1\x00" + provider + "\x00" + identity)
}

func (s *Store) sealSubscriptionCredential(provider string, credential subscriptionCredential) ([]byte, []byte, error) {
	data, err := json.Marshal(credential)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, s.aead.Seal(nil, nonce, data, subscriptionAAD(provider, credential.identity(provider))), nil
}

func (s *Store) openSubscriptionCredential(provider, identity string, version int, nonce, ciphertext []byte) (subscriptionCredential, error) {
	var credential subscriptionCredential
	if len(nonce) != s.aead.NonceSize() || (version != 0 && version != 1) {
		return credential, errors.New("invalid subscription credential format")
	}
	var aad []byte
	if version == 1 {
		aad = subscriptionAAD(provider, identity)
	}
	raw, err := s.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return credential, err
	}
	if err := json.Unmarshal(raw, &credential); err != nil {
		return credential, err
	}
	if credential.identity(provider) != identity {
		return credential, errors.New("subscription identity mismatch")
	}
	return credential, nil
}
