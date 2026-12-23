// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from '../lib/i18n';
import { PASSWORD_SYMBOLS, type RulesInput } from '../lib/passwordRules';

/*
 * How the passwords of the accounts made from a reusable account are
 * generated (ADR-0154): length, symbols or none, symbols left out.
 */

export function RulesFields({ id, value, onChange, disabled }: { id: string; value: RulesInput; onChange: (r: RulesInput) => void; disabled?: boolean }) {
  const t = useT();
  return (
    <>
      <label htmlFor={`${id}-len`} className="d">{t('acct.rules')}</label>
      <span className="win">
        <input
          id={`${id}-len`}
          className="box num"
          type="number"
          min={16}
          max={64}
          disabled={disabled}
          aria-label={t('acct.length')}
          placeholder={`24 (${t('acct.lengthDefault')})`}
          value={value.length}
          onChange={(e) => { onChange({ ...value, length: e.target.value }); }}
        />
        <label className="check">
          <input type="checkbox" checked={value.symbols} disabled={disabled} onChange={(e) => { onChange({ ...value, symbols: e.target.checked }); }} />
          {t('acct.symbols')}
        </label>
        {value.symbols && (
          <input
            className="box"
            maxLength={10}
            spellCheck={false}
            disabled={disabled}
            aria-label={t('acct.exclude')}
            title={PASSWORD_SYMBOLS}
            placeholder={t('acct.exclude')}
            pattern="[!#%+.:=@_\-]*"
            value={value.exclude}
            onChange={(e) => { onChange({ ...value, exclude: e.target.value }); }}
          />
        )}
      </span>
    </>
  );
}
