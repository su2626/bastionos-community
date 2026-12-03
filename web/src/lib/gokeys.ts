// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useNavigate } from 'react-router';
import { useKeys } from './keys';
import { useNav } from './nav';
import { useIsAdmin } from './session';

/**
 * Global navigation keys: g then a letter; g then a digit opens a space;
 * g m folds the menu (single keys like [ belong to the pages).
 */
export function useGoKeys() {
  const navigate = useNavigate();
  const admin = useIsAdmin();
  const nav = useNav();
  const spaceKeys: Record<string, () => void> = {};
  nav.spaces.forEach((s, i) => {
    spaceKeys[`g ${String(i + 1)}`] = () => {
      nav.open(s.id);
    };
  });
  useKeys({
    'g h': () => void navigate('/'),
    'g p': () => void navigate('/settings'),
    'g t': () => void navigate('/terminal'),
    'g m': nav.toggle,
    ...spaceKeys,
    ...(admin
      ? {
          'g d': () => void navigate('/admin'),
          'g a': () => void navigate('/admin/assets'),
          'g r': () => void navigate('/admin/policies'),
          'g s': () => void navigate('/admin/sessions'),
        }
      : {}),
  });
}
