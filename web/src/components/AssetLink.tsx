// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useAllAssets } from '../lib/policies';
import { useSession } from '../lib/session';

/** The name of an asset in the history, a link to it unless it was deleted (ADR-0164). */
export function AssetLink({ id, name, className }: { id: string; name: string; className?: string }) {
  const { org, permissions } = useSession();
  const reads = permissions.has('assets:read') || permissions.has('installation:organizations:read');
  const assets = useAllAssets(org?.id ?? '', org !== undefined && reads).data?.items;
  if (assets && !assets.some((a) => a.id === id)) return <span>{name}</span>;
  return (
    <Link className={className} to={`/admin/assets/${id}`}>
      {name}
    </Link>
  );
}
