// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"context"
	"crypto"
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
)

// The export of accounts with their secrets (ADR-0132), encrypted with a
// passphrase as the backups' secrets are (ADR-0055): OpenPGP, AES-256,
// iterated and salted SHA-256, integrity checked; gpg -d opens it.

// minExportPassphrase is the shortest passphrase accepted, as for the
// backups.
const minExportPassphrase = 12

var accountExportHeader = []string{"asset", "address", "platform", "username", "credential_type", "privileged", "status", "description",
	"secret_from_template", "secret_updated_at", "password", "private_key", "key_passphrase", "token", "ca_certificate"}

// exportPGPConfig is that of gpg's symmetric encryption at its strongest
// common setting: no AEAD packet, which older gpg versions do not read.
func exportPGPConfig() *packet.Config {
	return &packet.Config{
		DefaultCipher:          packet.CipherAES256,
		DefaultHash:            crypto.SHA256,
		DefaultCompressionAlgo: packet.CompressionNone,
		S2KConfig:              &s2k.Config{S2KMode: s2k.IteratedSaltedS2K, Hash: crypto.SHA256, S2KCount: 65011712},
	}
}

// encryptAccounts writes, encrypted with passphrase, the CSV that write
// fills.
func encryptAccounts(passphrase []byte, write func(*csv.Writer) error) (*bytes.Buffer, error) {
	var out bytes.Buffer
	plain, err := openpgp.SymmetricallyEncrypt(&out, passphrase, &openpgp.FileHints{FileName: "bastionos-accounts.csv"}, exportPGPConfig())
	if err != nil {
		return nil, err
	}
	if _, err := plain.Write([]byte("\xef\xbb\xbf")); err != nil {
		return nil, err
	}
	// Lines end in LF: with CRLF, encoding/csv drops the carriage
	// returns of a field and turns its line feeds into CRLF, which would
	// change a password or a private key.
	w := csv.NewWriter(plain)
	if err := w.Write(accountExportHeader); err != nil {
		return nil, err
	}
	if err := write(w); err != nil {
		return nil, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	if err := plain.Close(); err != nil {
		return nil, err
	}
	return &out, nil
}

// exportProblem answers the export with a problem.
type exportProblem apigen.Problem

func (p exportProblem) VisitExportAccountSecretsResponse(w http.ResponseWriter) error {
	WriteProblem(w, apigen.Problem(p))
	return nil
}

var (
	errExportBrowserOnly = newProblem(http.StatusForbidden, "BROWSER_SESSION_REQUIRED", "Not open to API tokens",
		"Exporting secrets needs a session of the console.")
	errExportNoMFA = newProblem(http.StatusForbidden, "MFA_REQUIRED", "Authenticator app required",
		"Set up an authenticator app first: exporting secrets asks for one of its codes.")
)

func accountExportRow(a inventory.ExportedAccount) []string {
	updated := ""
	if a.SecretUpdatedAt != nil {
		updated = a.SecretUpdatedAt.UTC().Format(time.RFC3339)
	}
	row := []string{a.AssetName, a.Address, a.Platform, a.Username, a.CredentialType, strconv.FormatBool(a.Privileged), a.Status,
		a.Description, strconv.FormatBool(a.FromTemplate), updated}
	for i, v := range row {
		row[i] = csvCell(v)
	}
	// Secrets are written as they are: an apostrophe would change them.
	return append(row, a.Secret.Password, a.Secret.PrivateKey, a.Secret.Passphrase, a.Secret.Token, a.Secret.CACertificate)
}

// ExportAccountSecrets implements POST /orgs/{orgId}/account-exports.
func (s *Server) ExportAccountSecrets(ctx context.Context, req apigen.ExportAccountSecretsRequestObject) (apigen.ExportAccountSecretsResponseObject, error) {
	// Never an installation permission: whoever exports an
	// organization's secrets holds the right in it.
	c, visible, _, err := s.inventoryCaller(ctx, req.OrgId, authz.SecretsExport, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ExportAccountSecrets404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !c.inOrg.Has(authz.SecretsExport):
		return apigen.ExportAccountSecrets403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	// Only a session of the console exports: never an API token, which
	// could not give a second factor.
	p, ok := PrincipalFrom(ctx)
	if !ok || p.Session.ID == uuid.Nil {
		return exportProblem(errExportBrowserOnly), nil
	}
	reader, ok := s.Vault.(inventory.SecretReader)
	if s.Vault == nil || !ok {
		return apigen.ExportAccountSecrets503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	}
	b := req.Body
	if utf8.RuneCountInString(deref(b.Passphrase)) < minExportPassphrase {
		return apigen.ExportAccountSecrets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"The passphrase must have at least 12 characters.")}, nil
	}
	// The second factor again, for each export: a code used once.
	code := b.Code
	proof, method, prob, err := s.secondFactor(ctx, p, &code, true)
	switch {
	case err != nil:
		return nil, err
	case prob != nil:
		if prob.Code == "MFA_REQUIRED" {
			return exportProblem(errExportNoMFA), nil
		}
		return exportProblem(*prob), nil
	}
	f := inventory.AccountExportFilter{Node: idOrNil(b.NodeId), Asset: idOrNil(b.AssetId)}
	n := 0
	out, err := encryptAccounts([]byte(deref(b.Passphrase)), func(w *csv.Writer) error {
		var err error
		n, err = s.Inventory.ExportAccountSecrets(ctx, reader, req.OrgId, f, proof, method, func(a inventory.ExportedAccount) error {
			return w.Write(accountExportRow(a))
		})
		return err
	})
	switch {
	case errors.Is(err, inventory.ErrTooManyAccounts):
		return apigen.ExportAccountSecrets400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "TOO_MANY_ACCOUNTS", "Too many accounts",
				"An export holds at most 5,000 accounts: export a node or an asset at a time."))}, nil
	case errors.Is(err, inventory.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "exporting account secrets failed", "exported", n, "error", err)
		return apigen.ExportAccountSecrets503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	noStore := "no-store"
	name := `attachment; filename="bastionos-accounts-` + time.Now().UTC().Format("20060102-150405") + `.csv.gpg"`
	return apigen.ExportAccountSecrets200ApplicationoctetStreamResponse{Body: out, ContentLength: int64(out.Len()),
		Headers: apigen.ExportAccountSecrets200ResponseHeaders{CacheControl: &noStore, ContentDisposition: &name}}, nil
}
