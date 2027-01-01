// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { Choice } from './Panel';
import { DeleteButton } from './ui';

it('names a box by its name alone, and shows its explanation only when asked', async () => {
  const change = vi.fn();
  const u = userEvent.setup();
  render(<Choice type="checkbox" checked={false} onChange={change} name="auditeur" note="par le groupe dba" info="lit tout, ne modifie rien" />);
  await u.click(screen.getByRole('checkbox', { name: 'auditeur' }));
  expect(change).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole('note')).not.toBeInTheDocument();
  await u.click(screen.getByRole('button'));
  expect(screen.getByRole('note')).toHaveTextContent('lit tout, ne modifie rien');
  expect(change).toHaveBeenCalledTimes(1);
});

it('asks in words before a symbol removes anything', async () => {
  const remove = vi.fn();
  const u = userEvent.setup();
  render(<DeleteButton icon="x" label="retirer" confirm="retirer bob ?" busy={false} onDelete={remove} />);
  await u.click(screen.getByRole('button', { name: 'retirer' }));
  expect(remove).not.toHaveBeenCalled();
  await u.click(screen.getByRole('button', { name: 'retirer bob ?' }));
  expect(remove).toHaveBeenCalledTimes(1);
});
