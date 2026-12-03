// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen } from '@testing-library/react';
import type { UserEvent } from '@testing-library/user-event';

/** Picks in a search field: types what is given, then clicks the option. */
export async function choose(user: UserEvent, field: HTMLElement, text: string, option: string | RegExp = text) {
  await user.click(field);
  await user.type(field, text);
  await user.click(await screen.findByRole('option', { name: option }));
}
