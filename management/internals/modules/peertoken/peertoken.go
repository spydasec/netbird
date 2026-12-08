package peertoken

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
)

const TTL = 7 * 24 * time.Hour

var ErrInvalidToken = errors.New("invalid peer token")

var ErrPeerNotAllowed = errors.New("peer not allowed")

type Claims struct {
	PeerID string `json:"p"`
	Exp    int64  `json:"e"`
}

type Signer struct {
	key []byte
	now func() time.Time
}

func NewSigner(storeKey, domain string) (*Signer, error) {
	if domain == "" {
		return nil, errors.New("token domain is required")
	}
	secret := []byte(storeKey)
	if storeKey == "" {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generate token key: %w", err)
		}
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(domain))
	return &Signer{key: mac.Sum(nil), now: time.Now}, nil
}

func (s *Signer) SetClock(now func() time.Time) {
	s.now = now
}

func (s *Signer) Issue(peerID string) (payload, signature string, err error) {
	raw, err := json.Marshal(Claims{PeerID: peerID, Exp: s.now().Add(TTL).Unix()})
	if err != nil {
		return "", "", fmt.Errorf("marshal token claims: %w", err)
	}
	payload = base64.RawURLEncoding.EncodeToString(raw)
	return payload, s.sign(payload), nil
}

func (s *Signer) Verify(authorization string) (*Claims, error) {
	value, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok {
		return nil, ErrInvalidToken
	}
	signature, payload, ok := strings.Cut(value, ".")
	if !ok || !hmac.Equal([]byte(signature), []byte(s.sign(payload))) {
		return nil, ErrInvalidToken
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(raw, &claims); err != nil || claims.PeerID == "" {
		return nil, ErrInvalidToken
	}
	if s.now().Unix() >= claims.Exp {
		return nil, ErrInvalidToken
	}
	return &claims, nil
}

func (s *Signer) sign(payload string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func ActivePeer(ctx context.Context, st store.Store, accountID, peerID string) (*nbpeer.Peer, error) {
	peer, err := st.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, fmt.Errorf("%w: unknown peer", ErrPeerNotAllowed)
	}
	if peer.Status != nil && (peer.Status.RequiresApproval || peer.Status.LoginExpired) {
		return nil, fmt.Errorf("%w: pending approval or login expired", ErrPeerNotAllowed)
	}
	if peer.UserID != "" {
		user, err := st.GetUserByUserID(ctx, store.LockingStrengthNone, peer.UserID)
		if err != nil {
			return nil, fmt.Errorf("%w: unknown owner", ErrPeerNotAllowed)
		}
		if user.Blocked || user.PendingApproval {
			return nil, fmt.Errorf("%w: owner blocked or pending approval", ErrPeerNotAllowed)
		}
	}
	return peer, nil
}
