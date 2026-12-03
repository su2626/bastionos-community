// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from '../lib/i18n';
import type { Platform } from '../lib/inventory';
import type { Ports } from '../lib/ports';

/** The protocols a platform accepts, each with a box and, when on, its port. */
export function ProtocolPorts({ platform, ports, onChange }: { platform: Platform | undefined; ports: Ports; onChange: (p: Ports) => void }) {
  const t = useT();
  return (
    <span className="protos">
      {(platform?.protocols ?? []).map((p) => {
        const on = ports[p.name] !== undefined;
        return (
          <span key={p.name} className="proto-port">
            <label className="check">
              <input
                type="checkbox"
                checked={on}
                onChange={(e) => {
                  onChange(e.target.checked ? { ...ports, [p.name]: String(p.port) } : Object.fromEntries(Object.entries(ports).filter(([n]) => n !== p.name)));
                }}
              />
              {p.name}
            </label>
            {on && (
              <input
                className="box port"
                type="number"
                min={1}
                max={65535}
                required
                aria-label={t('assets.port', { protocol: p.name })}
                value={ports[p.name]}
                onChange={(e) => { onChange({ ...ports, [p.name]: e.target.value }); }}
              />
            )}
          </span>
        );
      })}
    </span>
  );
}
