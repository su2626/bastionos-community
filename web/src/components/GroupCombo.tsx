// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useDebounced } from '../lib/debounce';
import { useGroupSearch } from '../lib/policies';
import { Combo } from './Combo';

/**
 * A group picker that searches the organization's groups on the server as
 * the user types: hundreds of groups never load at once. `valueLabel` names
 * the chosen group, which the current results may not hold.
 */
export function GroupCombo({
  org,
  id,
  label,
  onPick,
  value,
  valueLabel,
  placeholder,
  disabled,
}: {
  org: string;
  id: string;
  label: string;
  onPick: (id: string, name: string) => void;
  value?: string | undefined;
  valueLabel?: string | undefined;
  placeholder?: string;
  disabled?: boolean;
}) {
  const [text, setText] = useState('');
  // The label of the last pick, for when the results no longer hold it.
  const [picked, setPicked] = useState<{ id: string; label: string } | undefined>();
  const q = useDebounced(text.trim(), 250);
  const found = useGroupSearch(org, q, org !== '');
  const options = (found.data?.items ?? []).map((g) => ({ id: g.id, label: g.name }));
  const known = valueLabel ?? (picked?.id === value ? picked?.label : undefined);
  if (value && known && !options.some((o) => o.id === value)) options.push({ id: value, label: known });
  return (
    <Combo
      id={id}
      label={label}
      options={options}
      onPick={(id) => {
        const o = options.find((x) => x.id === id);
        if (o) setPicked(o);
        onPick(id, o?.label ?? '');
      }}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      {...(value ? { value } : {})}
      {...(placeholder ? { placeholder } : {})}
      {...(disabled ? { disabled } : {})}
    />
  );
}
