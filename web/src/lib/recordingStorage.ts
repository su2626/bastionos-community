// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Where session recordings are stored (ADR-0166): the installation's own
 * storage, or an S3 bucket.
 */

export type RecordingStorage = Schemas['RecordingStorage'];
export type RecordingBucketInput = Schemas['RecordingBucketInput'];
export type RecordingStorageUpdate = Schemas['RecordingStorageUpdate'];

const path = '/installation/recording-storage';
const key = ['installation', 'recording-storage'] as const;

export function useRecordingStorage() {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<RecordingStorage>('GET', path, undefined, signal),
    // A move is followed while it runs.
    refetchInterval: (q) => (q.state.data?.move.state === 'running' ? 3000 : false),
  });
}

function useStorageChange<T>(send: (v: T) => Promise<RecordingStorage>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: send,
    onSuccess: (st) => {
      qc.setQueryData(key, st);
    },
  });
}

export const useSetRecordingStorage = () => useStorageChange((body: RecordingStorageUpdate) => api<RecordingStorage>('PUT', path, body));

export const useMoveRecordings = () => useStorageChange((start: boolean) => api<RecordingStorage>(start ? 'POST' : 'DELETE', `${path}/move`));

export function useTestRecordingStorage() {
  return useMutation({
    mutationFn: (body: RecordingBucketInput) => api<Schemas['RecordingStorageTestResult']>('POST', `${path}/test`, body),
  });
}

/** An https:// base URL without a path, as the server accepts it. */
export function validEndpoint(v: string): boolean {
  if (v === '') return true;
  if (!URL.canParse(v) || /[\s?#]/.test(v)) return false;
  const u = new URL(v);
  return u.protocol === 'https:' && u.username === '' && u.password === '' && u.pathname === '/';
}

export function validBucket(v: string): boolean {
  return /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(v);
}
