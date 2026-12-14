// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import type { Key } from './messages';
import { useSession } from './session';

// The background tasks of the installation (ADR-0128): what the control
// plane and its retention jobs run on their own, with their last run.
// Read-only: the console never starts one.

export type BackgroundTask = Schemas['BackgroundTask'];

/** Who sees them: those who watch the installation's operation. */
export const TASKS_PERMISSION = 'installation:operations:read';

export function useBackgroundTasks() {
  const { permissions } = useSession();
  return useQuery({
    queryKey: ['system', 'tasks'],
    queryFn: ({ signal }) => api<{ items: BackgroundTask[] }>('GET', '/system/tasks', undefined, signal),
    enabled: permissions.has(TASKS_PERMISSION),
    refetchInterval: 30_000,
  });
}

/** The state shown for a task. */
export type TaskState = 'ok' | 'failed' | 'late' | 'never';

export function taskState(x: BackgroundTask): TaskState {
  if (!x.ran) return 'never';
  if (x.late) return 'late';
  return x.last_outcome === 'failed' ? 'failed' : 'ok';
}

export function taskNameKey(name: BackgroundTask['name']): Key {
  return `tasks.name.${name}` as Key;
}

export function taskHintKey(name: BackgroundTask['name']): Key {
  return `tasks.hint.${name}` as Key;
}

/** How often a task runs, in words. */
export function everyText(seconds: number, t: (k: Key, v?: Record<string, string | number>) => string): string {
  if (seconds % 86400 === 0) return seconds === 86400 ? t('tasks.every.day') : t('tasks.every.days', { n: seconds / 86400 });
  if (seconds % 3600 === 0) return seconds === 3600 ? t('tasks.every.hour') : t('tasks.every.hours', { n: seconds / 3600 });
  if (seconds % 60 === 0) return seconds === 60 ? t('tasks.every.minute') : t('tasks.every.minutes', { n: seconds / 60 });
  return t('tasks.every.seconds', { n: seconds });
}
