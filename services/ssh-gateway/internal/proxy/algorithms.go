// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import "golang.org/x/crypto/ssh"

// sshAlgorithms is what the gateway offers its users (PT5-SSH-03): no
// SHA-1 (diffie-hellman-group14-sha1, hmac-sha1, hmac-sha1-96), no
// encrypt-and-MAC (the MACs without -etm) and no 2048-bit
// diffie-hellman-group14-sha256, whose cost also feeds the DHEat
// exhaustion (CVE-2002-20001), and no NIST curve (ecdh-sha2-nistp256,
// -384, -521), whose constants nobody can explain. Every SSH client of the last ten years (OpenSSH 7.4,
// PuTTY 0.68, WinSCP, Windows' OpenSSH) has curve25519-sha256 and an AEAD
// cipher.
func sshAlgorithms() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{
			ssh.KeyExchangeMLKEM768X25519,
			ssh.KeyExchangeCurve25519,
		},
		Ciphers: []string{
			ssh.CipherChaCha20Poly1305,
			ssh.CipherAES256GCM,
			ssh.CipherAES128GCM,
			ssh.CipherAES256CTR,
			ssh.CipherAES192CTR,
			ssh.CipherAES128CTR,
		},
		MACs: []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM},
	}
}

// userKeyAlgorithms is what the user's own key may sign with (ADR-0161):
// never SHA-1 (ssh-rsa) nor DSA. ECDSA stays, unlike in the key exchange:
// many hardware keys hold nothing else.
var userKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512,
}
