// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { LangContext } from '../lib/i18n';
import { Combo } from './Combo';

const options = Array.from({ length: 40 }, (_, i) => ({ id: `g${String(i)}`, label: `team-${String(i).padStart(2, '0')}` }));

describe('search field', () => {
  it('brings the option reached with the arrows into view, and picks it with Enter', async () => {
    const seen: string[] = [];
    // jsdom has no layout: record which option is asked to scroll into view.
    Element.prototype.scrollIntoView = function (this: Element) {
      seen.push(this.textContent);
    };
    const onPick = vi.fn();
    const user = userEvent.setup();
    render(
      <LangContext value="en">
        <Combo id="c" label="groups" options={options} onPick={onPick} />
      </LangContext>,
    );
    await user.click(screen.getByRole('combobox', { name: 'groups' }));
    await user.keyboard('{ArrowDown}{ArrowDown}{ArrowDown}');
    expect(seen.at(-1)).toBe('team-03');
    expect(screen.getByRole('option', { name: 'team-03' })).toHaveAttribute('aria-selected', 'true');
    await user.keyboard('{ArrowUp}{Enter}');
    expect(seen.at(-1)).toBe('team-02');
    expect(onPick).toHaveBeenCalledWith('g2');
  });

  it('keeps Enter from submitting the form when the search matches nothing', async () => {
    const onPick = vi.fn();
    const onSubmit = vi.fn((e: { preventDefault: () => void }) => { e.preventDefault(); });
    const user = userEvent.setup();
    render(
      <LangContext value="en">
        <form onSubmit={onSubmit}>
          <Combo id="c" label="groups" options={options} onPick={onPick} />
        </form>
      </LangContext>,
    );
    await user.type(screen.getByRole('combobox', { name: 'groups' }), 'nothing like this{Enter}');
    expect(onSubmit).not.toHaveBeenCalled();
    expect(onPick).not.toHaveBeenCalled();
    expect(screen.getByRole('listbox', { name: 'groups' })).toBeInTheDocument();
  });
});
