// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useNavigate, useParams } from 'react-router';
import { WebTerminal, type TermState } from '../components/WebTerminal';
import { useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { parseTarget } from '../lib/terminal';
import { stateLine } from '../lib/termstate';
import { TERMINAL_THEMES } from '../lib/themes';

/** The account@asset field: Enter opens the terminal. */
export function TargetForm({ initial = '', autoFocus = false }: { initial?: string; autoFocus?: boolean }) {
  const t = useT();
  const navigate = useNavigate();
  const [value, setValue] = useState(initial);
  const [invalid, setInvalid] = useState(false);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const target = parseTarget(value);
        if (!target) {
          setInvalid(true);
          return;
        }
        setInvalid(false);
        void navigate(`/connect/${encodeURIComponent(`${target.account}@${target.asset}`)}`);
      }}
    >
      <label className="qc">
        <span className="hi b">connect ▸</span>
        <input
          value={value}
          autoFocus={autoFocus}
          autoCapitalize="off"
          autoComplete="off"
          spellCheck={false}
          aria-label={t('term.target')}
          aria-invalid={invalid}
          aria-describedby="qc-help"
          placeholder={t('home.quickPlaceholder')}
          onChange={(e) => {
            setValue(e.target.value);
          }}
        />
      </label>
      <p id="qc-help" className={invalid ? 'bad pad' : 'f pad'}>
        {invalid ? t('term.targetInvalid') : t('home.quickHelp')}
      </p>
    </form>
  );
}

/** A web terminal on account@asset of the current organization (EP-SSH-02). */
export function ConnectPage() {
  const t = useT();
  const { target: raw = '' } = useParams();
  const { session, org } = useSession();
  const target = parseTarget(raw);
  const theme = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  const [state, setState] = useState<TermState>({ kind: 'connecting' });
  const [attempt, setAttempt] = useState(0);
  const line = stateLine(t, state);
  const done = state.kind === 'ended' || state.kind === 'refused';

  return (
    <>
      <div className="head">
        <h1>{t('term.title')}</h1>
        <span className="d">{target ? `${target.account}@${target.asset}` : t('term.subtitle')}</span>
      </div>
      {!target || !org || !theme ? (
        <div className="pad">
          {/* A new target remounts the page through the route. */}
          <TargetForm initial={raw} autoFocus />
          {!org && <p className="d pad">{t('home.noOrg')}</p>}
        </div>
      ) : (
        <div className="webterm-page">
          <div className="webterm-bar">
            <span className={line.tone} role="status">
              {line.text}
            </span>
            {done && (
              <button
                type="button"
                className="btn r"
                onClick={() => {
                  setState({ kind: 'connecting' });
                  setAttempt((a) => a + 1);
                }}
              >
                {t('term.reconnect')}
              </button>
            )}
          </div>
          <WebTerminal
            key={`${org.id}/${raw}`}
            org={org.id}
            account={target.account}
            asset={target.asset}
            theme={theme}
            suggestions={session.preferences.terminal_suggestions}
            attempt={attempt}
            onState={setState}
          />
          <p className="f">{t('term.note')}</p>
        </div>
      )}
    </>
  );
}
