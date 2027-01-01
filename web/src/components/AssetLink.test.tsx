// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AssetLink } from './AssetLink';

const list = { data: undefined as { items: { id: string }[] } | undefined };
vi.mock('../lib/policies', () => ({ useAllAssets: () => list }));
vi.mock('../lib/session', () => ({ useSession: () => ({ org: { id: 'o' }, permissions: new Set(['assets:read']) }) }));

const show = () =>
  render(
    <MemoryRouter>
      <AssetLink id="a1" name="web-01" />
    </MemoryRouter>,
  );

describe('AssetLink', () => {
  it('links to an asset that exists', () => {
    list.data = { items: [{ id: 'a1' }] };
    show();
    expect(screen.getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/admin/assets/a1');
  });

  it('only names a deleted asset', () => {
    list.data = { items: [{ id: 'a2' }] };
    show();
    expect(screen.getByText('web-01')).toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });
});
