// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useDebounced } from '../lib/debounce';
import { useOrgAccounts } from '../lib/inventory';
import { useConnector, useConnectors } from '../lib/connectors';
import { useZone, useZones, zoneWay } from '../lib/zones';
import { Combo } from './Combo';

/**
 * A zone picker that searches the organization's zones on the server
 * (ADR-0040): hundreds of zones never load at once. '' is no zone.
 */
export function ZoneCombo({ org, id, label, value, onChange, disabled }: { org: string; id: string; label: string; value: string; onChange: (id: string) => void; disabled?: boolean }) {
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useZones(org, q);
  const current = useZone(org, value);
  const options = (found.data?.items ?? []).map((z) => ({ id: z.id, label: `${z.name} · ${zoneWay(z)}` }));
  if (value && current.data && !options.some((o) => o.id === value)) options.push({ id: value, label: `${current.data.name} · ${zoneWay(current.data)}` });
  return (
    <span className="actions">
      <Combo
        id={id}
        label={label}
        options={options}
        onPick={onChange}
        onSearch={setText}
        truncated={Boolean(found.data?.next_cursor)}
        {...(value ? { value } : {})}
        {...(disabled ? { disabled } : {})}
      />
      {value && !disabled && (
        <button type="button" className="btn" aria-label={`${label} ×`} onClick={() => { onChange(''); }}>
          ×
        </button>
      )}
    </span>
  );
}

/**
 * A picker of one account among every asset's, searched on the server by
 * username or asset name: the jump account of a zone.
 */
export function AccountCombo({ org, id, label, value, valueLabel, onChange }: { org: string; id: string; label: string; value: string; valueLabel?: string; onChange: (id: string, label: string) => void }) {
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useOrgAccounts(org, q ? { q } : {}, org !== '');
  const options = (found.data?.items ?? []).filter((a) => a.status === 'active').map((a) => ({ id: a.id, label: `${a.username}@${a.asset_name}` }));
  if (value && valueLabel && !options.some((o) => o.id === value)) options.push({ id: value, label: valueLabel });
  return (
    <Combo
      id={id}
      label={label}
      options={options}
      onPick={(picked) => { onChange(picked, options.find((o) => o.id === picked)?.label ?? ''); }}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      {...(value ? { value } : {})}
    />
  );
}

/**
 * A picker of one site connector (ADR-0042), searched on the server by
 * name: the connector a zone is reached through.
 */
export function ConnectorCombo({ org, id, label, value, onChange }: { org: string; id: string; label: string; value: string; onChange: (id: string) => void }) {
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useConnectors(org, q);
  const current = useConnector(org, value);
  const options = (found.data?.items ?? []).map((c) => ({ id: c.id, label: c.name }));
  if (value && current.data && !options.some((o) => o.id === value)) options.push({ id: value, label: current.data.name });
  return (
    <Combo
      id={id}
      label={label}
      options={options}
      onPick={onChange}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      {...(value ? { value } : {})}
    />
  );
}
