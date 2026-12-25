// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"mime/quotedprintable"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/connect"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestValidAddress(t *testing.T) {
	for _, a := range []string{"a@b.c", "admin@corp.example", "x.y+z@sub.example.ch"} {
		if !ValidAddress(a) {
			t.Errorf("%q refused", a)
		}
	}
	for _, a := range []string{"", "a", "Name <a@b.c>", "a@b.c, d@e.f", "a@b.c\r\nBcc: x@y.z", "a b@c.d", "@b.c"} {
		if ValidAddress(a) {
			t.Errorf("%q accepted", a)
		}
	}
}

func TestValidateUpdate(t *testing.T) {
	ok := Update{Enabled: true, Host: "smtp.corp.example", Security: SecurityStartTLS, FromAddress: "bastion@corp.example", Language: "fr"}
	if err := ok.validate(); err != nil || ok.Port != 587 || ok.FromName != "BastionOS" {
		t.Fatalf("valid: %+v %v", ok, err)
	}
	bad := []Update{
		{Enabled: true, Security: SecurityStartTLS, FromAddress: "a@b.c", Language: "fr"},     // no host
		{Enabled: true, Host: "smtp", Security: SecurityStartTLS, Language: "fr"},             // no sender
		{Host: "smtp", Security: "none", Language: "fr"},                                      // plain SMTP
		{Host: "smtp\r\nX", Security: SecurityTLS, Language: "fr"},                            // header injection
		{Host: "smtp", Security: SecurityTLS, Language: "de"},                                 // language
		{Host: "smtp", Security: SecurityTLS, Language: "fr", FromName: "a\nb"},               // name
		{Host: "smtp", Security: SecurityTLS, Language: "fr", Port: 70000},                    // port
		{Host: "smtp", Security: SecurityTLS, Language: "fr", FromAddress: "Bastion <a@b.c>"}, // address
	}
	for i, u := range bad {
		if err := u.validate(); !errors.Is(err, ErrInvalidSettings) {
			t.Errorf("%d accepted: %+v", i, u)
		}
	}
}

func TestRender(t *testing.T) {
	s := &Service{publicURL: "https://bastion.example"}
	until := time.Date(2027, 1, 2, 3, 4, 0, 0, time.UTC)
	n := notice{event: EventReviewDecided, at: until, org: "Main", person: "Alice (alice)", asset: "web-1", status: "denied",
		comment: "pas en prod", path: "/"}
	subject, body := s.render(n, "fr")
	if subject != "[BastionOS] Votre demande a été traitée : refusée" {
		t.Fatalf("subject: %q", subject)
	}
	for _, want := range []string{"Asset : web-1", "Commentaire : pas en prod", "https://bastion.example/", "Message automatique"} {
		if !strings.Contains(body, want) {
			t.Fatalf("body lacks %q:\n%s", want, body)
		}
	}
	n.event, n.status, n.until = EventAccessEnding, "", &until
	subject, body = s.render(n, "en")
	if subject != "[BastionOS] Access ending soon" || !strings.Contains(body, "Until: 2027-01-02 03:04 UTC") {
		t.Fatalf("en: %q\n%s", subject, body)
	}
	for _, e := range Events() {
		if fr.events[e.Key].subject == "" || en.events[e.Key].subject == "" {
			t.Errorf("%s has no text", e.Key)
		}
	}
}

func TestBackoffAndPermanent(t *testing.T) {
	if backoff(1) != time.Minute || backoff(5) != 3*time.Hour || backoff(9) != 6*time.Hour {
		t.Fatal("backoff")
	}
	if !permanent(&textproto.Error{Code: 550}) || permanent(&textproto.Error{Code: 451}) || permanent(io.EOF) {
		t.Fatal("permanent")
	}
}

// fakeSealer seals by prefixing.
type fakeSealer struct{}

func (fakeSealer) Encrypt(_ context.Context, p []byte) (string, error) {
	return "sealed:" + string(p), nil
}
func (fakeSealer) Decrypt(_ context.Context, c string) ([]byte, error) {
	return []byte(strings.TrimPrefix(c, "sealed:")), nil
}

type mailed struct {
	to, data, auth string
	tls            bool
}

// relay is a minimal SMTP server with STARTTLS and AUTH PLAIN.
type relay struct {
	ln    net.Listener
	tls   *tls.Config
	roots *x509.CertPool
	mu    sync.Mutex
	got   []mailed
	down  bool
}

func newRelay(t *testing.T) *relay {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{ln: ln, roots: roots, tls: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	return r
}

func (r *relay) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *relay) setDown(v bool) {
	r.mu.Lock()
	r.down = v
	r.mu.Unlock()
}

func (r *relay) mails() []mailed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]mailed(nil), r.got...)
}

func (r *relay) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r.mu.Lock()
	down := r.down
	r.mu.Unlock()
	if down {
		_, _ = io.WriteString(c, "421 down\r\n")
		return
	}
	tp := textproto.NewConn(c)
	_ = tp.PrintfLine("220 relay")
	var m mailed
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		switch strings.ToUpper(strings.SplitN(line, " ", 2)[0]) {
		case "EHLO":
			if m.tls {
				_ = tp.PrintfLine("250-relay\r\n250 AUTH PLAIN")
			} else {
				_ = tp.PrintfLine("250-relay\r\n250 STARTTLS")
			}
		case "STARTTLS":
			_ = tp.PrintfLine("220 go")
			tc := tls.Server(c, r.tls)
			if tc.Handshake() != nil {
				return
			}
			c, tp, m.tls = tc, textproto.NewConn(tc), true
		case "AUTH":
			m.auth = line
			_ = tp.PrintfLine("235 ok")
		case "MAIL":
			_ = tp.PrintfLine("250 ok")
		case "RCPT":
			if strings.Contains(line, "refused@") {
				_ = tp.PrintfLine("550 no such user")
				continue
			}
			m.to = line
			_ = tp.PrintfLine("250 ok")
		case "DATA":
			_ = tp.PrintfLine("354 go")
			data, _ := tp.ReadDotBytes()
			body, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(string(data))))
			m.data = string(data) + "\n" + string(body)
			r.mu.Lock()
			r.got = append(r.got, m)
			r.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
		case "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 no")
		}
	}
}

func dialer(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func appendEvent(t *testing.T, db *store.DB, org uuid.UUID, ev audit.Event) {
	t.Helper()
	ev.Org = org
	if ev.Outcome == "" {
		ev.Outcome = audit.Success
	}
	if err := db.InOrg(t.Context(), org, func(tx pgx.Tx) error { return audit.Append(t.Context(), tx, ev) }); err != nil {
		t.Fatal(err)
	}
}

func TestNotifications(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	org := store.SystemOrgID
	people := iam.New(db)
	admin, err := people.CreateMember(ctx, org, iam.UserCreate{Username: "admin", DisplayName: "Admin", Email: "admin@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	alice, err := people.CreateMember(ctx, org, iam.UserCreate{Username: "alice", DisplayName: "Alice", Email: "alice@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO role_bindings (id, org_id, role, user_id) VALUES ($1, $2, 'org_admin', $3)", uuid.New(), org, admin.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := newRelay(t)
	s := New(db, fakeSealer{}, dialer, "https://bastion.example")
	s.SetRoots(r.roots)
	denied := func(command string) {
		appendEvent(t, db, org, audit.Event{Schema: connect.SessionCommand, Actor: &audit.Actor{Type: audit.ActorUser, ID: alice.ID.String()},
			Data: map[string]any{"policy_action": "deny", "command": command, "policy_name": "no-stop"}})
	}
	pass := func() {
		t.Helper()
		if err := s.Pass(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// A user name needs its password; the password never comes back.
	if _, err := s.SetSettings(ctx, Update{Host: "127.0.0.1", Port: r.port(), Security: SecurityStartTLS, Username: "relay",
		FromAddress: "bastion@corp.example", Language: "fr"}, admin); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("user name without a password: %v", err)
	}
	pw := "s3cret"
	st, err := s.SetSettings(ctx, Update{Enabled: true, Host: "127.0.0.1", Port: r.port(), Security: SecurityStartTLS,
		Username: "relay", Password: &pw, FromAddress: "bastion@corp.example", Language: "fr"}, admin)
	if err != nil || !st.HasPassword || !st.Enabled || st.UpdatedByName != "admin" {
		t.Fatalf("settings: %+v %v", st, err)
	}

	// The test e-mail goes through STARTTLS, then AUTH.
	if err := s.TestMail(ctx, "ops@corp.example", admin); err != nil {
		t.Fatal(err)
	}
	if got := r.mails(); len(got) != 1 || !got[0].tls || got[0].auth == "" || !strings.Contains(got[0].to, "ops@corp.example") ||
		!strings.Contains(got[0].data, "E-mail de test") || !strings.Contains(got[0].data, "Auto-Submitted: auto-generated") {
		t.Fatalf("test mail: %+v", got)
	}

	// The first pass only starts the cursors: nothing of the past.
	denied("rm -rf /")
	pass()
	if n := len(r.mails()); n != 1 {
		t.Fatalf("past sent: %d", n)
	}

	// A denied command goes to the administrators, an access ending to
	// the person concerned.
	denied("shutdown -h now")
	appendEvent(t, db, org, audit.Event{Schema: access.PolicyEnding, Actor: &audit.Actor{Type: audit.ActorSystem},
		Data: map[string]any{"name": "prod", "valid_until": "2027-01-02T03:04:00Z", "users": []string{alice.ID.String()}, "groups": []string{}}})
	pass()
	got := r.mails()
	if len(got) != 3 {
		t.Fatalf("sent: %d", len(got))
	}
	if !strings.Contains(got[1].to, "admin@corp.example") || !strings.Contains(got[1].data, "shutdown -h now") {
		t.Fatalf("command denied: %+v", got[1])
	}
	if !strings.Contains(got[2].to, "alice@corp.example") || !strings.Contains(got[2].data, "Accès : prod") {
		t.Fatalf("access ending: %+v", got[2])
	}

	// A burst of failed sign-ins: one e-mail.
	for range LoginThreshold + 2 {
		appendEvent(t, db, org, audit.Event{Schema: audit.LoginFailed, Outcome: audit.Failure, Actor: &audit.Actor{Type: audit.ActorAnonymous}})
	}
	pass()
	if got := r.mails(); len(got) != 4 || !strings.Contains(got[3].data, "Échecs : ") {
		t.Fatalf("login burst: %d", len(got))
	}

	// A recipient the event cannot have is refused; a rule off sends
	// nothing.
	if _, err := s.SetRule(ctx, org, Rule{Event: EventCommandDenied, ToReviewers: true}, admin); !errors.Is(err, ErrInvalidRule) {
		t.Fatalf("reviewers of a denied command: %v", err)
	}
	rule, err := s.SetRule(ctx, org, Rule{Event: EventCommandDenied, ToAdmins: true, Addresses: []string{"SOC@corp.example"}}, admin)
	if err != nil || !rule.Custom || rule.Enabled || rule.Addresses[0] != "soc@corp.example" {
		t.Fatalf("rule: %+v %v", rule, err)
	}
	denied("reboot")
	pass()
	if n := len(r.mails()); n != 4 {
		t.Fatalf("rule off: %d", n)
	}

	// A recipient the relay refuses is given up.
	if _, err := s.SetRule(ctx, org, Rule{Event: EventCommandDenied, Enabled: true, Addresses: []string{"refused@corp.example"}}, admin); err != nil {
		t.Fatal(err)
	}
	denied("halt")
	pass()
	box, err := s.Outbox(ctx, org, 10)
	if err != nil || len(box) != 4 || box[0].Status != StatusFailed || !strings.Contains(box[0].Error, "550") {
		t.Fatalf("refused: %+v %v", box, err)
	}

	// The relay down: the message waits, the outage is recorded.
	if _, err := s.ResetRule(ctx, org, EventCommandDenied, admin); err != nil {
		t.Fatal(err)
	}
	r.setDown(true)
	denied("poweroff")
	pass()
	box, _ = s.Outbox(ctx, org, 10)
	if len(box) != 5 || box[0].Status != StatusPending || box[0].Attempts != 1 {
		t.Fatalf("relay down: %+v", box[0])
	}
	if st, _ := s.Settings(ctx); st.FailingSince == nil || st.LastError == "" {
		t.Fatalf("outage not recorded: %+v", st)
	}

	// Off: nothing queued, nor later.
	if _, err := s.SetSettings(ctx, Update{Host: "127.0.0.1", Port: r.port(), Security: SecurityStartTLS, Username: "relay",
		FromAddress: "bastion@corp.example", Language: "fr"}, admin); err != nil {
		t.Fatal(err)
	}
	denied("init 0")
	pass()
	r.setDown(false)
	st, err = s.SetSettings(ctx, Update{Enabled: true, Host: "127.0.0.1", Port: r.port(), Security: SecurityStartTLS,
		Username: "relay", FromAddress: "bastion@corp.example", Language: "fr"}, admin)
	if err != nil || !st.HasPassword {
		t.Fatalf("on again: %+v %v", st, err)
	}
	pass()
	if box, _ = s.Outbox(ctx, org, 10); len(box) != 5 {
		t.Fatalf("queued while off: %d", len(box))
	}
}

func TestAccessGrantedAndExpired(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	org := store.SystemOrgID
	people := iam.New(db)
	admin, err := people.CreateMember(ctx, org, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := people.CreateMember(ctx, org, iam.UserCreate{Username: "bob", DisplayName: "Bob", Email: "bob@corp.example"})
	if err != nil {
		t.Fatal(err)
	}
	r := newRelay(t)
	s := New(db, nil, dialer, "")
	s.SetRoots(r.roots)
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	if _, err := s.SetSettings(ctx, Update{Enabled: true, Host: "127.0.0.1", Port: r.port(), Security: SecurityStartTLS,
		FromAddress: "bastion@corp.example", Language: "en"}, admin); err != nil {
		t.Fatal(err)
	}
	if err := s.Pass(ctx); err != nil { // starts the cursors
		t.Fatal(err)
	}
	until := now.Add(time.Hour)
	if err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO access_policies (id, org_id, name, effect, valid_until) VALUES ($1, $2, 'prod', 'allow', $3)`,
			id, org, until); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO access_policy_subjects (org_id, policy_id, user_id) VALUES ($1, $2, $3)", org, id, bob.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Pass(ctx); err != nil { // told once
		t.Fatal(err)
	}
	got := r.mails()
	if len(got) != 1 || !strings.Contains(got[0].to, "bob@corp.example") || !strings.Contains(got[0].data, "Access granted") {
		t.Fatalf("granted: %+v", got)
	}
	now = until.Add(time.Minute)
	if err := s.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if got = r.mails(); len(got) != 2 || !strings.Contains(got[1].data, "Access expired") {
		t.Fatalf("expired: %+v", got)
	}
}

// The stored password serves only the relay and the user it was typed for:
// changing one of them asks for it again.
func TestPasswordStaysWithItsRelay(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	admin, err := iam.New(db).CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	first, second := newRelay(t), newRelay(t)
	first.roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.tls.Certificates[0].Certificate[0]}))
	s := New(db, fakeSealer{}, dialer, "https://bastion.example")
	s.SetRoots(first.roots)
	pw := "s3cret"
	base := Update{Enabled: true, Host: "127.0.0.1", Port: first.port(), Security: SecurityStartTLS, Username: "relay",
		FromAddress: "bastion@corp.example", Language: "fr"}
	with := func(change func(*Update)) Update {
		u := base
		change(&u)
		return u
	}
	if _, err := s.SetSettings(ctx, with(func(u *Update) { u.Password = &pw }), admin); err != nil {
		t.Fatal(err)
	}

	for name, u := range map[string]Update{
		"host":     with(func(u *Update) { u.Host = "localhost" }),
		"port":     with(func(u *Update) { u.Port = second.port() }),
		"security": with(func(u *Update) { u.Security = SecurityTLS }),
		"username": with(func(u *Update) { u.Username = "other" }),
	} {
		if _, err := s.SetSettings(ctx, u, admin); !errors.Is(err, ErrPasswordRequired) {
			t.Errorf("%s changed without the password: %v", name, err)
		}
	}
	// Refused, the change left nothing behind: the test still goes to the
	// first relay.
	if err := s.TestMail(ctx, "ops@corp.example", admin); err != nil {
		t.Fatal(err)
	}
	if len(first.mails()) != 1 || len(second.mails()) != 0 {
		t.Fatalf("first %d, second %d", len(first.mails()), len(second.mails()))
	}

	// The rest changes without it.
	if st, err := s.SetSettings(ctx, with(func(u *Update) { u.FromName = "Bastion"; u.Language = "en" }), admin); err != nil || !st.HasPassword {
		t.Fatalf("sender changed: %+v %v", st, err)
	}
	// Typed again, it goes with the new relay.
	if _, err := s.SetSettings(ctx, with(func(u *Update) { u.Port = second.port(); u.Password = &pw }), admin); err != nil {
		t.Fatal(err)
	}
	if err := s.TestMail(ctx, "ops@corp.example", admin); err != nil || len(second.mails()) != 1 || second.mails()[0].auth == "" {
		t.Fatalf("second relay: %v %+v", err, second.mails())
	}

	// Without a user name no password is needed, and none is kept to come
	// back with a later user name.
	st, err := s.SetSettings(ctx, with(func(u *Update) { u.Username = "" }), admin)
	if err != nil || st.HasPassword {
		t.Fatalf("no user name: %+v %v", st, err)
	}
	if _, err := s.SetSettings(ctx, base, admin); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("user name back without a password: %v", err)
	}
}
