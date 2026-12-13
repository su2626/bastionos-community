// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Import of a hypervisor's machines (ADR-0121), in every edition: the
 * control plane reads Proxmox VE or VMware vSphere (vCenter, ESXi) once,
 * with a credential it does not keep, and the administrator imports the
 * machines chosen as assets. The continuous synchronization of saved
 * sources is the premium Infrastructure Discovery's.
 */

export type HypervisorKind = Schemas['HypervisorKind'];
export type HypervisorConnection = Schemas['HypervisorConnection'];
export type HypervisorPreview = Schemas['HypervisorPreview'];
export type HypervisorMachine = Schemas['HypervisorMachine'];
export type HypervisorCertificate = Schemas['HypervisorCertificate'];
export type HypervisorImportRequest = Schemas['HypervisorImportRequest'];
export type HypervisorImportResult = Schemas['HypervisorImportResult'];

export const HYPERVISOR_KINDS: readonly HypervisorKind[] = ['proxmox', 'vmware'];

export const HYPERVISOR_URL_EXAMPLE: Record<HypervisorKind, string> = {
  proxmox: 'https://pve.example.com:8006',
  vmware: 'https://vcenter.example.com',
};

/** The most machines one import request carries. */
export const IMPORT_BATCH = 500;

/** Reads the machines of a hypervisor; the credential is not kept. */
export function usePreviewHypervisor(org: string) {
  return useMutation({
    mutationFn: (body: HypervisorConnection) => api<HypervisorPreview>('POST', `/orgs/${org}/hypervisor-imports/preview`, body),
  });
}

/** Imports machines as assets, in batches of IMPORT_BATCH. */
export function useImportHypervisor(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: HypervisorImportRequest) => {
      const results: HypervisorImportResult['results'] = [];
      for (let i = 0; i < body.machines.length; i += IMPORT_BATCH) {
        const r = await api<HypervisorImportResult>('POST', `/orgs/${org}/hypervisor-imports`, { ...body, machines: body.machines.slice(i, i + IMPORT_BATCH) });
        results.push(...r.results);
        // The asset cap stops the import: the next batches would be refused too.
        if (r.results.some((x) => x.code === 'ASSET_LIMIT_REACHED')) {
          for (const m of body.machines.slice(i + IMPORT_BATCH)) results.push({ key: m.key, outcome: 'failed', code: 'NOT_TRIED' });
          break;
        }
      }
      return { results };
    },
    onSettled: () => qc.invalidateQueries({ queryKey: ['inventory', org] }),
  });
}

/** Whether a machine is ticked at first: it has an address and its name is free. */
export function importable(m: HypervisorMachine): boolean {
  return m.address !== '' && !m.name_taken;
}
