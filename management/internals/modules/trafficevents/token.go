package trafficevents

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var errInvalidToken = errors.New("invalid traffic events token")

const (
	tokenTTL       = 7 * 24 * time.Hour
	tokenKeyDomain = "netbird-traffic-events-token-v1"
)

type tokenClaims struct {
	PeerID string `json:"p"`
	Exp    int64  `json:"e"`
}

type tokenSigner struct {
	key []byte
	now func() time.Time
}

// newTokenSigner derives the signing key from the store encryption key, so every
// management instance sharing a store accepts the same tokens. Without one, the key is
// random and tokens stop verifying after a restart, when clients get new ones anyway.
func newTokenSigner(storeKey string) (*tokenSigner, error) {
	secret := []byte(storeKey)
	if storeKey == "" {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate token key: %w", err)
		}
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(tokenKeyDomain))
	return &tokenSigner{key: mac.Sum(nil), now: time.Now}, nil
}

func (s *tokenSigner) issue(peerID string) (payload, signature string, err error) {
	raw, err := json.Marshal(tokenClaims{PeerID: peerID, Exp: s.now().Add(tokenTTL).Unix()})
	if err != nil {
		return "", "", fmt.Errorf("marshal token claims: %w", err)
	}
	payload = base64.RawURLEncoding.EncodeToString(raw)
	return payload, s.sign(payload), nil
}

func (s *tokenSigner) verify(authorization string) (*tokenClaims, error) {
	value, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok {
		return nil, errInvalidToken
	}
	signature, payload, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(signature), []byte(s.sign(payload))) {
		return nil, errInvalidToken
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, errInvalidToken
	}
	var claims tokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil || claims.PeerID == "" {
		return nil, errInvalidToken
	}
	if s.now().Unix() >= claims.Exp {
		return nil, errInvalidToken
	}
	return &claims, nil
}

func (s *tokenSigner) sign(payload string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
