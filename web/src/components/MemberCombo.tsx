// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useDebounced } from '../lib/debounce';
import { useMemberSearch } from '../lib/supervision';
import { Combo } from './Combo';

/**
 * A member picker that searches the organization's members on the server
 * as the user types: hundreds of members never load at once.
 */
export function MemberCombo({
  org,
  id,
  label,
  onPick,
  value,
  placeholder,
}: {
  org: string;
  id: string;
  label: string;
  onPick: (id: string, name: string) => void;
  value?: string | undefined;
  placeholder?: string;
}) {
  const [text, setText] = useState('');
  // The label of the last pick, for when the results no longer hold it.
  const [picked, setPicked] = useState<{ id: string; label: string } | undefined>();
  const q = useDebounced(text.trim(), 250);
  const found = useMemberSearch(org, q);
  const options = (found.data?.items ?? []).map((u) => ({
    id: u.id,
    label: u.display_name && u.display_name !== u.username ? `${u.username} · ${u.display_name}` : u.username,
  }));
  if (value && picked?.id === value && !options.some((o) => o.id === value)) options.push(picked);
  return (
    <Combo
      id={id}
      label={label}
      options={options}
      onPick={(picked) => {
        const o = options.find((x) => x.id === picked);
        if (o) setPicked(o);
        onPick(picked, o?.label ?? '');
      }}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      {...(value ? { value } : {})}
      {...(placeholder ? { placeholder } : {})}
    />
  );
}
