// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mailnotify

import (
	"strconv"
	"strings"
	"time"
)

// notice is one event to tell, before it is put in words.
type notice struct {
	event   string
	at      time.Time
	org     string // the organization's name
	actor   string // who acted
	person  string // who it concerns
	asset   string
	account string
	command string
	policy  string
	name    string // the access or the export destination
	until   *time.Time
	status  string // approved, denied, expired
	comment string
	count   int
	path    string // the console's page
	// recipients
	subjects  []string // user IDs the event concerns
	groups    []string // group IDs the event concerns
	reviewers []string // user IDs that may decide
	revGroups []string // group IDs that may decide
	actorID   string
}

type eventText struct{ subject, intro string }

type phrases struct {
	footer, testSubject, testBody                                                                          string
	org, actor, person, asset, account, command, policy, access, until, decision, comment, count, at, open string
	statuses                                                                                               map[string]string
	events                                                                                                 map[string]eventText
}

var fr = phrases{
	footer:      "Message automatique de BastionOS : ne pas y répondre.",
	testSubject: "[BastionOS] E-mail de test",
	testBody:    "Ceci est un e-mail de test envoyé depuis la console BastionOS par %s : le serveur SMTP fonctionne.",
	org:         "Organisation", actor: "Par", person: "Utilisateur", asset: "Asset", account: "Compte", command: "Commande",
	policy: "Règle", access: "Accès", until: "Jusqu'au", decision: "Décision", comment: "Commentaire", count: "Échecs",
	at: "Date", open: "Ouvrir dans la console",
	statuses: map[string]string{"approved": "approuvée", "denied": "refusée", "expired": "expirée sans décision"},
	events: map[string]eventText{
		EventCommandDenied:      {"Commande interdite bloquée", "Une commande interdite a été bloquée."},
		EventCommandAlert:       {"Commande sous alerte exécutée", "Une commande soumise à une règle d'alerte a été exécutée."},
		EventSessionTerminated:  {"Session coupée", "Une session a été coupée par un administrateur."},
		EventLoginFailures:      {"Échecs de connexion répétés", "Plusieurs connexions à BastionOS ont échoué en peu de temps."},
		EventPanic:              {"Mode panique déclenché", "Le mode panique a été déclenché : les accès sont gelés."},
		EventAuditExportFailing: {"Export de l'audit en échec", "L'export du journal d'audit vers une destination échoue."},
		EventCommandReview:      {"Commande à approuver", "Une commande attend votre approbation."},
		EventConnectionReview:   {"Connexion à approuver", "Une connexion attend votre approbation."},
		EventAccessRequest:      {"Nouvelle demande d'accès", "Une demande d'accès a été déposée."},
		EventReviewDecided:      {"Votre demande a été traitée", "Votre demande d'approbation a reçu une réponse."},
		EventAccessGranted:      {"Accès accordé", "Un accès vous a été accordé."},
		EventAccessDenied:       {"Accès refusé", "Votre demande d'accès a été refusée."},
		EventAccessEnding:       {"Accès bientôt terminé", "Un de vos accès va bientôt expirer."},
		EventAccessExpired:      {"Accès expiré", "Un de vos accès a expiré."},
	},
}

var en = phrases{
	footer:      "Automatic message from BastionOS: do not reply.",
	testSubject: "[BastionOS] Test e-mail",
	testBody:    "This is a test e-mail sent from the BastionOS console by %s: the SMTP server works.",
	org:         "Organization", actor: "By", person: "User", asset: "Asset", account: "Account", command: "Command",
	policy: "Rule", access: "Access", until: "Until", decision: "Decision", comment: "Comment", count: "Failures",
	at: "Date", open: "Open in the console",
	statuses: map[string]string{"approved": "approved", "denied": "denied", "expired": "expired without a decision"},
	events: map[string]eventText{
		EventCommandDenied:      {"Forbidden command blocked", "A forbidden command was blocked."},
		EventCommandAlert:       {"Alerting command run", "A command watched by an alert rule was run."},
		EventSessionTerminated:  {"Session terminated", "A session was terminated by an administrator."},
		EventLoginFailures:      {"Repeated sign-in failures", "Several sign-ins to BastionOS failed in a short time."},
		EventPanic:              {"Panic mode triggered", "Panic mode was triggered: access is frozen."},
		EventAuditExportFailing: {"Audit export failing", "The export of the audit log to a destination is failing."},
		EventCommandReview:      {"Command to approve", "A command is waiting for your approval."},
		EventConnectionReview:   {"Connection to approve", "A connection is waiting for your approval."},
		EventAccessRequest:      {"New access request", "An access request was filed."},
		EventReviewDecided:      {"Your request was decided", "Your approval request got an answer."},
		EventAccessGranted:      {"Access granted", "Access was granted to you."},
		EventAccessDenied:       {"Access denied", "Your access request was denied."},
		EventAccessEnding:       {"Access ending soon", "One of your accesses ends soon."},
		EventAccessExpired:      {"Access expired", "One of your accesses has expired."},
	},
}

func texts(lang string) phrases {
	if lang == "en" {
		return en
	}
	return fr
}

// language is the language of a recipient: theirs when BastionOS speaks
// it, else the installation's.
func language(user, installation string) string {
	if user == "fr" || user == "en" {
		return user
	}
	if installation == "en" {
		return "en"
	}
	return "fr"
}

// oneLine keeps a value on one bounded line.
func oneLine(v string, max int) string {
	v = strings.Join(strings.Fields(v), " ")
	if r := []rune(v); len(r) > max {
		v = string(r[:max-1]) + "…"
	}
	return v
}

// render puts n in words in lang: the subject and the body.
func (s *Service) render(n notice, lang string) (string, string) {
	t := texts(lang)
	et := t.events[n.event]
	sep := " : " // French typography
	if lang == "en" {
		sep = ": "
	}
	var b strings.Builder
	b.WriteString(et.intro + "\n\n")
	line := func(label, v string) {
		if v != "" {
			b.WriteString(label + sep + oneLine(v, 300) + "\n")
		}
	}
	line(t.org, n.org)
	line(t.person, n.person)
	line(t.actor, n.actor)
	line(t.asset, n.asset)
	line(t.account, n.account)
	line(t.command, n.command)
	line(t.policy, n.policy)
	line(t.access, n.name)
	if n.until != nil {
		line(t.until, n.until.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if n.status != "" {
		line(t.decision, t.statuses[n.status])
	}
	line(t.comment, n.comment)
	if n.count > 0 {
		line(t.count, strconv.Itoa(n.count))
	}
	line(t.at, n.at.UTC().Format("2006-01-02 15:04:05 UTC"))
	if l := s.link(n.path); l != "" {
		b.WriteString("\n" + t.open + sep + l + "\n")
	}
	b.WriteString("\n-- \n" + t.footer + "\n")
	subject := "[BastionOS] " + et.subject
	if n.status != "" {
		subject += sep + t.statuses[n.status]
	}
	return oneLine(subject, 200), b.String()
}
