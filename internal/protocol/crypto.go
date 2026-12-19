package protocol

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// KeyMaterial is one job's ephemeral X25519 key pair.
type KeyMaterial struct {
	Private *ecdh.PrivateKey
	Public  string // base64 raw 32-byte public key
}

// NewKeyMaterial creates an ephemeral X25519 key pair.
func NewKeyMaterial() (*KeyMaterial, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyMaterial{
		Private: priv,
		Public:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

func decodePublicKey(s string) (*ecdh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != 32 {
		return nil, errors.New("invalid public key length")
	}
	return ecdh.X25519().NewPublicKey(raw)
}

// SessionKeys are direction-specific AES-256 keys plus the punch HMAC key.
// Windows sends with Send and receives with Recv; Ubuntu does the opposite.
type SessionKeys struct {
	Send  []byte
	Recv  []byte
	Punch []byte
}

func derive(shared, salt []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, shared, salt, info, 32)
}

// DeriveSessionKeys computes keys from this side's private key and the peer's
// public key. The public keys are exchanged on the authenticated control
// channel; the server never learns either private key.
func DeriveSessionKeys(priv *ecdh.PrivateKey, peerPublicB64 string, sessionID []byte, role Role) (*SessionKeys, error) {
	if priv == nil {
		return nil, errors.New("nil private key")
	}
	if len(sessionID) == 0 {
		return nil, errors.New("empty session id")
	}
	peerPub, err := decodePublicKey(peerPublicB64)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	w2u, err := derive(shared, sessionID, "p2p-transfer/v1/windows-to-ubuntu")
	if err != nil {
		return nil, err
	}
	u2w, err := derive(shared, sessionID, "p2p-transfer/v1/ubuntu-to-windows")
	if err != nil {
		return nil, err
	}
	punch, err := derive(shared, sessionID, "p2p-transfer/v1/punch")
	if err != nil {
		return nil, err
	}
	k := &SessionKeys{Punch: punch}
	switch role {
	case RoleWindows:
		k.Send = w2u
		k.Recv = u2w
	case RoleUbuntu:
		k.Send = u2w
		k.Recv = w2u
	default:
		return nil, errors.New("invalid role")
	}
	return k, nil
}

// PunchMAC authenticates a punching probe.
func PunchMAC(key []byte, kind string, sessionID, a, b []byte) []byte {
	input := make([]byte, 0, len(kind)+len(sessionID)+len(a)+len(b)+4)
	input = append(input, kind...)
	input = append(input, '|')
	input = append(input, sessionID...)
	input = append(input, '|')
	input = append(input, a...)
	input = append(input, '|')
	input = append(input, b...)
	return hmacSHA256(key, input)
}
