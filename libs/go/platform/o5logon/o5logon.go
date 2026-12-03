// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package o5logon is the cryptography of Oracle's O5LOGON sign-in, both
// sides (ADR-0110): the client's, with which the database gateway signs in
// to a server as an account, and the server's, with which it checks the
// connection token a client signs in with. Only the 12C verifier (PBKDF2
// with SHA-512) is offered to clients; servers may answer with the 11G
// verifier (SHA-1) too.
//
// The algorithm follows python-oracledb's thin mode (Oracle's own client,
// UPL or Apache 2.0), which documents the protocol.
package o5logon

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" // #nosec G501 -- the protocol's 11G session key derivation
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- the protocol's 11G verifier
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
)

// Verifier types (AUTH_VFR_DATA's flags).
const (
	Verifier11G1 = 0xb152
	Verifier11G2 = 0x1b25
	Verifier12C  = 0x4815
)

// Iterations is the PBKDF2 iteration count of the verifiers the gateway
// makes (AUTH_PBKDF2_VGEN_COUNT), Oracle's default.
const Iterations = 4096

// Derivations is the PBKDF2 iteration count of the gateway's combined
// session key (AUTH_PBKDF2_SDER_COUNT), Oracle's default.
const Derivations = 3

// ErrProtocol is a sign-in message that does not decrypt as it should.
var ErrProtocol = errors.New("o5logon: invalid sign-in data")

// speedyKey derives the 12C password key with PBKDF2-SHA512, the
// password, and the salt followed by the constant AUTH_PBKDF2_SPEEDY_KEY.
func speedyKey(password string, salt []byte, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha512.New, password, append(append([]byte(nil), salt...), "AUTH_PBKDF2_SPEEDY_KEY"...), iterations, 64)
}

// Key12C is the 12C verifier's key for password and salt: what a server
// keeps of a password, and what encrypts the session keys.
func Key12C(password string, salt []byte, iterations int) ([]byte, error) {
	sk, err := speedyKey(password, salt, iterations)
	if err != nil {
		return nil, err
	}
	h := sha512.Sum512(append(sk, salt...))
	return h[:32], nil
}

// encrypt is AES-CBC with a zero IV and PKCS#7 padding, as O5LOGON does.
func encrypt(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	n := aes.BlockSize - len(plain)%aes.BlockSize
	p := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(n)}, n)...)
	out := make([]byte, len(p))
	// The zero IV is O5LOGON's own: each plaintext is a fresh random
	// session key, or the password behind a random prefix.
	cipher.NewCBCEncrypter(blk, make([]byte, aes.BlockSize)).CryptBlocks(out, p) // #nosec G407 -- O5LOGON's IV
	return out, nil
}

// decrypt is AES-CBC with a zero IV, without removing the padding.
func decrypt(key, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, ErrProtocol
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(blk, make([]byte, aes.BlockSize)).CryptBlocks(out, data)
	return out, nil
}

// unpad removes PKCS#7 padding.
func unpad(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, ErrProtocol
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, ErrProtocol
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, ErrProtocol
		}
	}
	return b[:len(b)-n], nil
}

func hexUpper(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }

// comboKey combines the server's and the client's session keys into the
// key that encrypts the password.
func comboKey(server, client, cskSalt []byte, derivations int) ([]byte, error) {
	if len(server) == 48 && len(client) == 48 {
		// 11G: MD5 of the XOR of bytes 16 to 40.
		var x [24]byte
		for i := 16; i < 40; i++ {
			x[i-16] = server[i] ^ client[i]
		}
		a := md5.Sum(x[:16]) // #nosec G401 -- the protocol's derivation
		b := md5.Sum(x[16:]) // #nosec G401 -- the protocol's derivation
		return append(a[:], b[:]...)[:24], nil
	}
	if len(server) < 32 || len(client) < 32 || len(cskSalt) == 0 {
		return nil, ErrProtocol
	}
	material := hexUpper(append(append([]byte(nil), client[:32]...), server[:32]...))
	return pbkdf2.Key(sha512.New, material, cskSalt, derivations, 32)
}

// ServerChallenge is what a server sends in answer to the first phase:
// the values of AUTH_SESSKEY, AUTH_VFR_DATA (and its verifier type),
// AUTH_PBKDF2_CSK_SALT, AUTH_PBKDF2_VGEN_COUNT and AUTH_PBKDF2_SDER_COUNT.
type ServerChallenge struct {
	SessionKey  string // hex
	Salt        string // hex
	Verifier    uint32
	CSKSalt     string // hex
	Iterations  int
	Derivations int
}

// ClientAnswer is a client's second phase: the values of AUTH_SESSKEY,
// AUTH_PASSWORD and, for 12C, AUTH_PBKDF2_SPEEDY_KEY, and the combined
// key that checks the server's AUTH_SVR_RESPONSE.
type ClientAnswer struct {
	SessionKey string
	Password   string
	SpeedyKey  string
	Combo      []byte
}

// Answer signs in with password to a server that sent c, as a client.
func Answer(c ServerChallenge, password string) (ClientAnswer, error) {
	salt, err := hex.DecodeString(c.Salt)
	if err != nil {
		return ClientAnswer{}, ErrProtocol
	}
	var key, speedy []byte
	switch c.Verifier {
	case Verifier12C:
		it := c.Iterations
		if it < 4096 || it > 100000000 {
			it = 4096
		}
		if speedy, err = speedyKey(password, salt, it); err != nil {
			return ClientAnswer{}, err
		}
		h := sha512.Sum512(append(append([]byte(nil), speedy...), salt...))
		key = h[:32]
	case Verifier11G1, Verifier11G2:
		h := sha1.Sum(append([]byte(password), salt...)) // #nosec G401 -- the protocol's 11G verifier
		key = append(h[:], 0, 0, 0, 0)
	default:
		return ClientAnswer{}, ErrProtocol
	}
	esk, err := hex.DecodeString(c.SessionKey)
	if err != nil {
		return ClientAnswer{}, ErrProtocol
	}
	server, err := decrypt(key, esk)
	if err != nil {
		return ClientAnswer{}, err
	}
	client := make([]byte, len(server))
	if _, err := rand.Read(client); err != nil {
		return ClientAnswer{}, err
	}
	ec, err := encrypt(key, client)
	if err != nil {
		return ClientAnswer{}, err
	}
	cskSalt, err := hex.DecodeString(c.CSKSalt)
	if err != nil {
		return ClientAnswer{}, ErrProtocol
	}
	der := c.Derivations
	if der < 3 || der > 100000000 {
		der = 3
	}
	combo, err := comboKey(server, client, cskSalt, der)
	if err != nil {
		return ClientAnswer{}, err
	}
	a := ClientAnswer{SessionKey: hexUpper(ec[:len(client)]), Combo: combo}
	if a.Password, err = encryptSalted(combo, []byte(password), 0); err != nil {
		return ClientAnswer{}, err
	}
	if speedy != nil {
		if a.SpeedyKey, err = encryptSalted(combo, speedy, 80); err != nil {
			return ClientAnswer{}, err
		}
	}
	return a, nil
}

// encryptSalted encrypts 16 random bytes and b, hex; cut keeps that many
// bytes when it is not 0.
func encryptSalted(key, b []byte, cut int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	out, err := encrypt(key, append(salt, b...))
	if err != nil {
		return "", err
	}
	if cut > 0 && cut < len(out) {
		out = out[:cut]
	}
	return hexUpper(out), nil
}

// decryptSalted is the reverse of encryptSalted (with padding).
func decryptSalted(key []byte, h string) ([]byte, error) {
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, ErrProtocol
	}
	p, err := decrypt(key, b)
	if err != nil {
		return nil, err
	}
	if p, err = unpad(p); err != nil {
		return nil, err
	}
	if len(p) < 16 {
		return nil, ErrProtocol
	}
	return p[16:], nil
}

// serverResponse is the plain text of AUTH_SVR_RESPONSE after its salt.
var serverResponse = []byte("SERVER_TO_CLIENT")

// CheckServerResponse checks a server's AUTH_SVR_RESPONSE with the
// combined key of the client's answer.
func CheckServerResponse(combo []byte, h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil {
		return false
	}
	p, err := decrypt(combo, b)
	if err != nil || len(p) < 32 {
		return false
	}
	return bytes.Equal(p[16:32], serverResponse)
}

// Server is the server side of one sign-in, for a password whose 12C
// verifier key and salt it knows.
type Server struct {
	key     []byte
	salt    []byte
	session []byte
	cskSalt []byte
	combo   []byte
}

// NewServer starts a sign-in for the verifier key and salt.
func NewServer(key, salt []byte) (*Server, error) {
	s := &Server{key: key, salt: salt, session: make([]byte, 32), cskSalt: make([]byte, 16)}
	if _, err := rand.Read(s.session); err != nil {
		return nil, err
	}
	if _, err := rand.Read(s.cskSalt); err != nil {
		return nil, err
	}
	return s, nil
}

// Challenge is the server's answer to the first phase.
func (s *Server) Challenge() (ServerChallenge, error) {
	esk, err := encrypt(s.key, s.session)
	if err != nil {
		return ServerChallenge{}, err
	}
	return ServerChallenge{
		SessionKey: hexUpper(esk[:32]), Salt: hexUpper(s.salt), Verifier: Verifier12C,
		CSKSalt: hexUpper(s.cskSalt), Iterations: Iterations, Derivations: Derivations,
	}, nil
}

// Password decrypts the password of a client's second phase: the values
// of its AUTH_SESSKEY and AUTH_PASSWORD.
func (s *Server) Password(sessionKey, password string) (string, error) {
	esk, err := hex.DecodeString(sessionKey)
	if err != nil || len(esk) < 32 {
		return "", ErrProtocol
	}
	client, err := decrypt(s.key, esk[:32])
	if err != nil {
		return "", err
	}
	if s.combo, err = comboKey(s.session, client, s.cskSalt, Derivations); err != nil {
		return "", err
	}
	p, err := decryptSalted(s.combo, password)
	if err != nil {
		return "", err
	}
	return string(p), nil
}

// Response is the server's AUTH_SVR_RESPONSE, once Password succeeded.
func (s *Server) Response() (string, error) {
	if s.combo == nil {
		return "", ErrProtocol
	}
	return encryptSalted(s.combo, serverResponse, 0)
}
