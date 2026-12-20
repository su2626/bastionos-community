// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { CopyButton, DeleteButton, ErrorLine, Loading } from '../components/ui';
import {
  CIDR, IFACE, IPV4, NODE, useAcceptJoin, useClearVip, useCreateJoinToken, useFailover, useHA, useRefuseJoin, useRemoveNode, useSetVip,
  type HAJoin, type HAJoinToken, type HAState,
} from '../lib/ha';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { CODE, cleanCode } from '../lib/panic';

const TONE: Record<string, string> = { active: 'go', standby: 'hi', witness: 'd', silent: 'bad' };

function CodeInput({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  const t = useT();
  return (
    <input
      id={id}
      className="box code"
      inputMode="numeric"
      autoComplete="one-time-code"
      maxLength={40}
      placeholder="000000"
      aria-label={t('ha.code')}
      value={value}
      onChange={(e) => { onChange(e.target.value); }}
    />
  );
}

/** Make a join token: the command to paste on the new host, shown once. */
function AddHost({ bundled }: { bundled: boolean }) {
  const t = useT();
  const create = useCreateJoinToken();
  const [node, setNode] = useState('');
  const [role, setRole] = useState<'full' | 'witness'>('full');
  const [code, setCode] = useState('');
  const [issued, setIssued] = useState<HAJoinToken | null>(null);
  const ok = NODE.test(node) && CODE.test(cleanCode(code));
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    create.mutate({ node, role: bundled ? role : 'full', code: cleanCode(code) }, {
      onSuccess: (x) => { setIssued(x); setCode(''); setNode(''); },
    });
  };
  if (issued) {
    return (
      <section className="ha-part">
        <h2 className="sec"><b>{t('ha.command', { node: issued.join.node })}</b></h2>
        <pre className="box code ha-command">{issued.command}</pre>
        <p className="actions">
          <CopyButton text={issued.command} label={t('ha.copy')} />
        </p>
        <p className="d">{t('ha.token')}</p>
        <pre className="box code ha-command">{issued.token}</pre>
        <p className="actions">
          <CopyButton text={issued.token} label={t('ha.copyToken')} />
          <button className="btn" type="button" onClick={() => { setIssued(null); }}>{t('ha.done')}</button>
        </p>
      </section>
    );
  }
  return (
    <form className="ha-part" onSubmit={submit}>
      <h2 className="sec"><b>{t('ha.add')}</b></h2>
      <div className="form">
      <label htmlFor="ha-node" className="d">{t('ha.node')}</label>
      <input id="ha-node" className="box" value={node} maxLength={63} placeholder="b"
        aria-invalid={node !== '' && !NODE.test(node)} onChange={(e) => { setNode(e.target.value.trim().toLowerCase()); }} />
      {bundled && (
        <>
          <label htmlFor="ha-role" className="d">{t('ha.role')}</label>
          <select id="ha-role" className="box" value={role}
            onChange={(e) => { setRole(e.target.value === 'witness' ? 'witness' : 'full'); }}>
            <option value="full">{t('ha.role.full')}</option>
            <option value="witness">{t('ha.role.witness')}</option>
          </select>
        </>
      )}
      <label htmlFor="ha-code" className="d">{t('ha.code')}</label>
      <CodeInput id="ha-code" value={code} onChange={setCode} />
      </div>
      {create.isError && <ErrorLine error={create.error} />}
      <p className="actions">
        <button className="btn pri" type="submit" disabled={!ok || create.isPending}>{t('ha.makeToken')} ↵</button>
      </p>
    </form>
  );
}

function JoinRow({ j }: { j: HAJoin }) {
  const t = useT();
  const fmt = useDateFormat();
  const accept = useAcceptJoin();
  const refuse = useRefuseJoin();
  const [code, setCode] = useState('');
  return (
    <tr>
      <td className="b">{j.node}</td>
      <td>{t(`ha.role.${j.role}` as Key)}</td>
      <td>{t(`ha.join.${j.status}` as Key)}</td>
      <td>{j.pairing_code ? <span className="b mono">{j.pairing_code}</span> : '—'}</td>
      <td>{fmt.dateTime(j.expires_at)}</td>
      <td>
        {j.status === 'requested' && (
          <form className="actions" onSubmit={(e) => { e.preventDefault(); accept.mutate({ id: j.id, code: cleanCode(code) }); }}>
            <CodeInput id={`ha-accept-${j.id}`} value={code} onChange={setCode} />
            <button className="btn pri" type="submit" disabled={!CODE.test(cleanCode(code)) || accept.isPending}>{t('ha.accept')}</button>
          </form>
        )}
        {accept.isError && <ErrorLine error={accept.error} />}
        <DeleteButton label={t('ha.refuse')} confirm={t('ha.refuseConfirm', { node: j.node })} busy={refuse.isPending}
          onDelete={() => { refuse.mutate(j.id); }} />
      </td>
    </tr>
  );
}

type VipRow = { node: string; interface: string; address: string };

/** The virtual IP the full hosts share (ADR-0145). */
function VipCard({ state }: { state: HAState }) {
  const t = useT();
  const clear = useClearVip();
  const [code, setCode] = useState('');
  // A lapsed license keeps the address until it is let go.
  if (state.mode === 'single') {
    return state.vip ? (
      <section className="ha-part">
        <h2 className="sec"><b>{t('ha.vip')}</b></h2>
        <p className="mono">{state.vip.address}</p>
        {clear.isError && <ErrorLine error={clear.error} />}
        <p className="actions">
          <CodeInput id="ha-vip-clear-code" value={code} onChange={setCode} />
          <DeleteButton label={t('ha.vip.clear')} confirm={t('ha.vip.clearConfirm', { address: state.vip.address })}
            busy={clear.isPending || !CODE.test(cleanCode(code))}
            onDelete={() => { clear.mutate(cleanCode(code), { onSuccess: () => { setCode(''); } }); }} />
        </p>
      </section>
    ) : null;
  }
  return <VipForm state={state} />;
}

function VipForm({ state }: { state: HAState }) {
  const t = useT();
  const set = useSetVip();
  const clear = useClearVip();
  const full = state.nodes.filter((n) => n.role === 'full').map((n) => n.name);
  const initial = (): { address: string; router: string; rows: VipRow[] } => ({
    address: state.vip?.address ?? '',
    router: String(state.vip?.router_id ?? 51),
    rows: full.map((node) => state.vip?.hosts.find((h) => h.node === node) ?? { node, interface: 'eth0', address: '' }),
  });
  const [form, setForm] = useState(initial);
  const [code, setCode] = useState('');
  const codeOk = CODE.test(cleanCode(code));
  const router = Number(form.router);
  const rows = form.rows.filter((r) => r.address !== '');
  const ok = CIDR.test(form.address) && Number.isInteger(router) && router >= 1 && router <= 255 && rows.length >= 1
    && rows.every((r) => IPV4.test(r.address) && IFACE.test(r.interface));
  const row = (i: number, patch: Partial<VipRow>) => {
    setForm({ ...form, rows: form.rows.map((r, j) => (j === i ? { ...r, ...patch } : r)) });
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    set.mutate({ address: form.address, router_id: router, hosts: rows, code: cleanCode(code) }, { onSuccess: () => { setCode(''); } });
  };
  return (
    <form className="ha-part" onSubmit={submit}>
      <h2 className="sec"><b>{t('ha.vip')}</b></h2>
      <div className="form">
      <label htmlFor="ha-vip" className="d">{t('ha.vip.address')}</label>
      <input id="ha-vip" className="box mono" value={form.address} placeholder="192.0.2.10/24" maxLength={18}
        aria-invalid={form.address !== '' && !CIDR.test(form.address)} onChange={(e) => { setForm({ ...form, address: e.target.value.trim() }); }} />
      <label htmlFor="ha-router" className="d">{t('ha.vip.router')}</label>
      <input id="ha-router" className="box num" inputMode="numeric" value={form.router} maxLength={3}
        onChange={(e) => { setForm({ ...form, router: e.target.value.trim() }); }} />
      </div>
      <table className="ha-hosts">
        <thead>
          <tr><th>{t('ha.node')}</th><th>{t('ha.vip.interface')}</th><th>{t('ha.vip.hostAddress')}</th></tr>
        </thead>
        <tbody>
          {form.rows.map((r, i) => (
            <tr key={r.node}>
              <td className="b">{r.node}</td>
              <td><input className="box mono" aria-label={t('ha.vip.interface')} value={r.interface} maxLength={15}
                onChange={(e) => { row(i, { interface: e.target.value.trim() }); }} /></td>
              <td><input className="box mono" aria-label={t('ha.vip.hostAddress')} value={r.address} placeholder="192.0.2.11" maxLength={15}
                onChange={(e) => { row(i, { address: e.target.value.trim() }); }} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="form">
        <label htmlFor="ha-vip-code" className="d">{t('ha.code')}</label>
        <CodeInput id="ha-vip-code" value={code} onChange={setCode} />
      </div>
      {set.isError && <ErrorLine error={set.error} />}
      {clear.isError && <ErrorLine error={clear.error} />}
      <p className="actions">
        <button className="btn pri" type="submit" disabled={!ok || !codeOk || set.isPending}>{t('ha.vip.save')} ↵</button>
        {state.vip && (
          <DeleteButton label={t('ha.vip.clear')} confirm={t('ha.vip.clearConfirm', { address: state.vip.address })}
            busy={clear.isPending || !codeOk}
            onDelete={() => { clear.mutate(cleanCode(code), { onSuccess: () => { setCode(''); } }); }} />
        )}
      </p>
    </form>
  );
}

/** Whether the installation can fail over, and the failover on demand. */
function Failover({ state }: { state: HAState }) {
  const t = useT();
  const failover = useFailover();
  const [code, setCode] = useState('');
  const checks = state.checks ?? [];
  return (
    <form className="ha-part" onSubmit={(e) => { e.preventDefault(); failover.mutate(cleanCode(code), { onSuccess: () => { setCode(''); } }); }}>
      <h2 className="sec"><b>{t('ha.checks')}</b></h2>
      <ul className="ha-checks">
        {checks.map((c) => (
          <li key={c.name} title={c.detail}>
            <span className={c.ok ? 'go' : 'bad'} aria-hidden="true">{c.ok ? '✓' : '✗'}</span>
            <span className={c.ok ? undefined : 'bad'}>{t(`ha.check.${c.name}` as Key)}</span>
          </li>
        ))}
      </ul>
      {state.mode === 'active-passive' && (
        <>
          <div className="form">
            <label htmlFor="ha-failover" className="d">{t('ha.code')}</label>
            <CodeInput id="ha-failover" value={code} onChange={setCode} />
          </div>
          <p className="actions">
            <button className="btn" type="submit" disabled={!CODE.test(cleanCode(code)) || failover.isPending}>{t('ha.failover')}</button>
          </p>
          {failover.isSuccess && <p className="go">{t('ha.failover.sent')}</p>}
          {failover.isError && <ErrorLine error={failover.error} />}
        </>
      )}
    </form>
  );
}

/** Forgets a silent host, confirmed by a second-factor code. */
function ForgetNode({ name }: { name: string }) {
  const t = useT();
  const remove = useRemoveNode();
  const [code, setCode] = useState('');
  return (
    <span className="actions">
      {remove.isError && <ErrorLine error={remove.error} />}
      <CodeInput id={`ha-forget-${name}`} value={code} onChange={setCode} />
      <DeleteButton label={t('ha.forget')} confirm={t('ha.forgetConfirm', { node: name })}
        busy={remove.isPending || !CODE.test(cleanCode(code))}
        onDelete={() => { remove.mutate({ name, code: cleanCode(code) }, { onSuccess: () => { setCode(''); } }); }} />
    </span>
  );
}

/** The hosts of the installation and joining a new one (ADR-0144). */
export function HighAvailabilityPage() {
  const t = useT();
  const fmt = useDateFormat();
  const q = useHA();
  return (
    <>
      <div className="head">
        <h1>{t('ha.title')}</h1>
        {q.data && <span className="d">{t(`ha.mode.${q.data.mode}` as Key)}</span>}
      </div>
      <div className="pad">
        {q.isPending ? (
          <Loading />
        ) : q.isError ? (
          <ErrorLine error={q.error} />
        ) : !q.data.available ? (
          <p className="d">{t('ha.community')}</p>
        ) : (
          <>
            <div className="wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t('ha.node')}</th>
                    <th>{t('ha.role')}</th>
                    <th>{t('ha.state')}</th>
                    <th>{t('ha.version')}</th>
                    <th>{t('ha.lastSeen')}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {q.data.nodes.length === 0 && (
                    <tr><td colSpan={6} className="d">{t('ha.noNode')}</td></tr>
                  )}
                  {q.data.nodes.map((n) => (
                    <tr key={n.name}>
                      <td className="b">{n.name}</td>
                      <td>{t(`ha.role.${n.role}` as Key)}</td>
                      <td><span className={TONE[n.state]}>{t(`ha.state.${n.state}` as Key)}</span></td>
                      <td>{n.version || '—'}</td>
                      <td>{fmt.dateTime(n.last_seen_at)}</td>
                      <td>
                        {n.state === 'silent' && <ForgetNode name={n.name} />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {q.data.joins.length > 0 && (
              <div className="wrap ha-part">
                <h2 className="sec"><b>{t('ha.joins')}</b></h2>
                <table>
                  <thead>
                    <tr>
                      <th>{t('ha.node')}</th>
                      <th>{t('ha.role')}</th>
                      <th>{t('ha.state')}</th>
                      <th>{t('ha.pairing')}</th>
                      <th>{t('ha.expires')}</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {q.data.joins.map((j) => <JoinRow key={j.id} j={j} />)}
                  </tbody>
                </table>
              </div>
            )}
            {q.data.mode !== 'single' && <AddHost bundled={q.data.bundled === true} />}
            {(q.data.vip || (q.data.mode !== 'single' && q.data.nodes.some((n) => n.role === 'full'))) && (
              <VipCard key={JSON.stringify(q.data.vip ?? null) + q.data.nodes.map((n) => n.name).join(',')} state={q.data} />
            )}
            {q.data.checks && <Failover state={q.data} />}
          </>
        )}
      </div>
    </>
  );
}
