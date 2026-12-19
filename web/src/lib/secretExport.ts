// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation } from '@tanstack/react-query';
import { downloadFile } from './download';
import { postForFile, type Schemas } from './http';

/*
 * The export of accounts with their secrets (ADR-0132): a CSV encrypted
 * with a passphrase (OpenPGP, opened with gpg -d or Kleopatra). Only for
 * members holding secrets:export; the bastion audits it before reading.
 */

export type AccountSecretsExport = Schemas['AccountSecretsExport'];

/** The shortest passphrase the bastion accepts. */
export const MIN_EXPORT_PASSPHRASE = 12;

/** Asks for the encrypted export and hands it to the browser as a download. */
export function useExportAccountSecrets(org: string) {
  return useMutation({
    mutationFn: async (body: AccountSecretsExport) => {
      const { file, name } = await postForFile(`/orgs/${org}/account-exports`, body, 'bastionos-accounts.csv.gpg');
      downloadFile(file, name);
    },
  });
}
