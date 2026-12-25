// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package mailnotify sends the e-mails of the installation (ADR-0157):
// one SMTP relay chosen in the console, and, in each organization, rules
// that say who is told of what: the administrators of the security events,
// the reviewers of the requests waiting for them, the users of the access
// granted, refused, ending or ended. The events are read from the audit
// chain and the pending reviews, and the messages queued in an outbox
// sent with retries.
package mailnotify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// SettingsChanged is the audit schema of a change of the SMTP settings.
const SettingsChanged = "bastionos.audit.installation.smtp_changed/v1"

// TestSent is the audit schema of a test e-mail.
const TestSent = "bastionos.audit.installation.smtp_test/v1"

// Security of the connection to the relay. Plain SMTP is never used: the
// password and the messages would cross the network in clear.
const (
	SecurityStartTLS = "starttls"
	SecurityTLS      = "tls"
)

// Languages of the messages.
var Languages = []string{"fr", "en"}

// Errors.
var (
	// ErrInvalidSettings is a value out of bounds, or settings that cannot
	// be turned on.
	ErrInvalidSettings = errors.New("mailnotify: invalid settings")
	// ErrPasswordRequired: the relay or its user changes, and the stored
	// password was typed for the previous one.
	ErrPasswordRequired = errors.New("mailnotify: the password must be typed again")
	// ErrUnavailable: the password cannot be sealed or opened.
	ErrUnavailable = errors.New("mailnotify: the secret sealer is unavailable")
	// ErrNotConfigured: no relay is set up.
	ErrNotConfigured = errors.New("mailnotify: no SMTP relay configured")
)

// Sealer encrypts the relay's password: the sealer of the TOTP seeds.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext []byte) (string, error)
	Decrypt(ctx context.Context, ciphertext string) ([]byte, error)
}

// Dialer opens the TCP connection to the relay.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Settings are the SMTP relay of the installation.
type Settings struct {
	Enabled       bool
	Host          string
	Port          int
	Security      string
	Username      string
	HasPassword   bool
	FromAddress   string
	FromName      string
	Language      string
	UpdatedAt     *time.Time
	UpdatedByName string
	FailingSince  *time.Time
	LastError     string
	LastErrorAt   *time.Time
	ciphertext    string
}

// Update is a change of the settings. A nil Password keeps the stored
// one, which serves only the relay and the user it was typed for: with
// another host, port, security or user name it must be given again. An
// empty one removes it, and so does an empty Username.
type Update struct {
	Enabled     bool
	Host        string
	Port        int
	Security    string
	Username    string
	Password    *string
	FromAddress string
	FromName    string
	Language    string
}

const (
	sealPrefix  = "bastionos-smtp-password:"
	maxHost     = 253
	maxUsername = 256
	maxPassword = 512
	maxFromName = 64
	dialTimeout = 20 * time.Second
)

// ValidAddress reports whether a is one plain e-mail address (no name, no
// list, no line break).
func ValidAddress(a string) bool {
	if len(a) < 3 || len(a) > 254 || strings.ContainsAny(a, "\r\n<>,; \t\"") {
		return false
	}
	p, err := mail.ParseAddress(a)
	return err == nil && p.Address == a && p.Name == ""
}

func validHost(h string) bool {
	if h == "" || len(h) > maxHost || strings.ContainsAny(h, " \t\r\n/@[]") {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	for _, l := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !labelChar(c) {
				return false
			}
		}
	}
	return true
}

func labelChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func clean(v string) bool {
	return utf8.ValidString(v) && !strings.ContainsAny(v, "\r\n\x00")
}

func (u *Update) validate() error {
	u.Host = strings.TrimSpace(u.Host)
	u.FromAddress = strings.TrimSpace(u.FromAddress)
	u.FromName = strings.TrimSpace(u.FromName)
	if u.FromName == "" {
		u.FromName = "BastionOS"
	}
	if u.Port == 0 {
		u.Port = 587
	}
	switch {
	case u.Host != "" && !validHost(u.Host),
		u.Port < 1 || u.Port > 65535,
		u.Security != SecurityStartTLS && u.Security != SecurityTLS,
		len(u.Username) > maxUsername || !clean(u.Username),
		u.Password != nil && (len(*u.Password) > maxPassword || !clean(*u.Password)),
		u.FromAddress != "" && !ValidAddress(u.FromAddress),
		utf8.RuneCountInString(u.FromName) > maxFromName || !clean(u.FromName),
		u.Language != "fr" && u.Language != "en",
		u.Enabled && (u.Host == "" || u.FromAddress == ""):
		return ErrInvalidSettings
	}
	return nil
}

// Settings returns the relay's settings.
func (s *Service) Settings(ctx context.Context) (Settings, error) {
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = settingsTx(ctx, tx, false)
		return err
	})
	return out, err
}

func settingsTx(ctx context.Context, tx pgx.Tx, lock bool) (Settings, error) {
	var out Settings
	var by, ct *string
	q := `SELECT s.enabled, s.host, s.port, s.security, s.username, s.password_ciphertext, s.from_address, s.from_name,
		s.language, s.updated_at, u.username, s.failing_since, s.last_error, s.last_error_at
		FROM smtp_settings s LEFT JOIN users u ON u.id = s.updated_by`
	if lock {
		q += " FOR UPDATE OF s"
	}
	err := tx.QueryRow(ctx, q).Scan(&out.Enabled, &out.Host, &out.Port, &out.Security, &out.Username, &ct, &out.FromAddress,
		&out.FromName, &out.Language, &out.UpdatedAt, &by, &out.FailingSince, &out.LastError, &out.LastErrorAt)
	if err != nil {
		return out, err
	}
	if by != nil {
		out.UpdatedByName = *by
	}
	if ct != nil {
		out.ciphertext, out.HasPassword = *ct, true
	}
	return out, nil
}

// sameRelay reports whether u signs in to the relay of st as the same
// user.
func (st Settings) sameRelay(u Update) bool {
	return st.Host == u.Host && st.Port == u.Port && st.Security == u.Security && st.Username == u.Username
}

// SetSettings changes the settings; by is the administrator. The change is
// audited with the names of the fields changed, never the password.
func (s *Service) SetSettings(ctx context.Context, u Update, by iam.User) (Settings, error) {
	if err := u.validate(); err != nil {
		return Settings{}, err
	}
	var sealed *string
	if u.Username != "" && u.Password != nil && *u.Password != "" {
		if s.seal == nil {
			return Settings{}, ErrUnavailable
		}
		c, err := s.seal.Encrypt(ctx, append([]byte(sealPrefix), *u.Password...))
		if err != nil {
			return Settings{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		sealed = &c
	}
	var out Settings
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		prev, err := settingsTx(ctx, tx, true)
		if err != nil {
			return err
		}
		var ct *string
		switch {
		case u.Username == "":
			// No sign-in to the relay: no password to keep.
		case u.Password != nil:
			ct = sealed
		case prev.HasPassword && !prev.sameRelay(u):
			return ErrPasswordRequired
		case prev.HasPassword:
			ct = &prev.ciphertext
		}
		if u.Username != "" && ct == nil {
			return ErrInvalidSettings // a user name needs its password
		}
		var changed []string
		add := func(name string, differ bool) {
			if differ {
				changed = append(changed, name)
			}
		}
		add("enabled", prev.Enabled != u.Enabled)
		add("host", prev.Host != u.Host)
		add("port", prev.Port != u.Port)
		add("security", prev.Security != u.Security)
		add("username", prev.Username != u.Username)
		add("password", sealed != nil || prev.HasPassword != (ct != nil))
		add("from_address", prev.FromAddress != u.FromAddress)
		add("from_name", prev.FromName != u.FromName)
		add("language", prev.Language != u.Language)
		if len(changed) == 0 {
			out = prev
			return nil
		}
		now := s.now()
		if _, err := tx.Exec(ctx, `UPDATE smtp_settings SET enabled = $1, host = $2, port = $3, security = $4, username = $5,
			password_ciphertext = $6, from_address = $7, from_name = $8, language = $9, updated_by = $10, updated_at = $11,
			failing_since = NULL, last_error = '', last_error_at = NULL`,
			u.Enabled, u.Host, u.Port, u.Security, u.Username, ct, u.FromAddress, u.FromName, u.Language, by.ID, now); err != nil {
			return err
		}
		actor := audit.UserActor(by.ID, by.Username)
		if err := audit.Append(ctx, tx, audit.Event{Schema: SettingsChanged, Org: store.SystemOrgID, Actor: &actor,
			Outcome: audit.Success, Target: map[string]string{"resource": "smtp"},
			Data: map[string]any{"changed": changed, "enabled": u.Enabled, "host": u.Host, "port": u.Port}}); err != nil {
			return err
		}
		out, err = settingsTx(ctx, tx, false)
		return err
	})
	return out, err
}

// password opens the relay's password.
func (s *Service) password(ctx context.Context, st Settings) (string, error) {
	if !st.HasPassword {
		return "", nil
	}
	if s.seal == nil {
		return "", ErrUnavailable
	}
	p, err := s.seal.Decrypt(ctx, st.ciphertext)
	if err != nil || !bytes.HasPrefix(p, []byte(sealPrefix)) {
		return "", fmt.Errorf("%w: the password does not open", ErrUnavailable)
	}
	return string(p[len(sealPrefix):]), nil
}

// header encodes a header value that may hold non-ASCII text.
func header(v string) string { return mime.QEncoding.Encode("utf-8", v) }

// compose returns the message: plain text, quoted-printable, marked as
// sent by a machine so that no auto-reply answers it.
func compose(st Settings, to, subject, body string, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	from := mail.Address{Name: st.FromName, Address: st.FromAddress}
	domain := st.FromAddress[strings.LastIndexByte(st.FromAddress, '@')+1:]
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", header(subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", uuid.NewString(), domain)
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n")
	b.WriteString("X-Auto-Response-Suppress: All\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := w.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// send delivers one message through the relay. The connection is always
// encrypted (STARTTLS required, or TLS from the start) and the relay's
// certificate verified.
func (s *Service) send(ctx context.Context, st Settings, to, subject, body string) error {
	if !st.Enabled || st.Host == "" || st.FromAddress == "" {
		return ErrNotConfigured
	}
	if !ValidAddress(to) {
		return fmt.Errorf("%w: recipient", ErrInvalidSettings)
	}
	pass, err := s.password(ctx, st)
	if err != nil {
		return err
	}
	msg, err := compose(st, to, subject, body, s.now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	addr := net.JoinHostPort(st.Host, strconv.Itoa(st.Port))
	raw, err := s.dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	}
	cfg := &tls.Config{ServerName: st.Host, MinVersion: tls.VersionTLS12, RootCAs: s.roots}
	conn := raw
	if st.Security == SecurityTLS {
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, st.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello(s.hello); err != nil {
		return err
	}
	if st.Security == SecurityStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the relay does not offer STARTTLS")
		}
		if err := c.StartTLS(cfg); err != nil {
			return err
		}
	}
	if st.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", st.Username, pass, st.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(st.FromAddress); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// TestMail sends a test e-mail to to with the stored settings; by is the
// administrator. The attempt is audited, with the relay's error if any.
func (s *Service) TestMail(ctx context.Context, to string, by iam.User) error {
	if !ValidAddress(to) {
		return ErrInvalidSettings
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return err
	}
	t := texts(st.Language)
	body := fmt.Sprintf(t.testBody, by.Username) + "\n\n" + s.footer(t)
	sendErr := s.send(ctx, st, to, t.testSubject, body)
	outcome, data := audit.Success, map[string]any{"to": to}
	if sendErr != nil {
		outcome, data["error"] = audit.Failure, errorText(sendErr)
	}
	actor := audit.UserActor(by.ID, by.Username)
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return audit.Append(ctx, tx, audit.Event{Schema: TestSent, Org: store.SystemOrgID, Actor: &actor, Outcome: outcome,
			Target: map[string]string{"resource": "smtp"}, Data: data})
	}); err != nil {
		return err
	}
	return sendErr
}

// errorText is an error as shown and kept: one line, bounded.
func errorText(err error) string {
	m := strings.Join(strings.Fields(err.Error()), " ")
	if r := []rune(m); len(r) > 480 {
		m = string(r[:480]) + "…"
	}
	return m
}

// RootsFrom returns the system roots plus the PEM certificates in pem,
// for a relay signed by a private authority.
func RootsFrom(pem []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(pem) > 0 && !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate in the file")
	}
	return pool, nil
}
