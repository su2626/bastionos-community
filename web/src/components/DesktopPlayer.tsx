// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState } from 'react';
import { fitScale } from '../lib/desktop';
import { useT } from '../lib/i18n';
import type { Cast } from '../lib/recordings';
import GuacamoleLib, { type Guacamole } from '../vendor/guacamole/guacamole-common';
import { Watermark } from './Watermark';

/** m:ss of a duration in milliseconds. */
function clock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`;
}

/**
 * Replays the recording of a remote desktop (ADR-0067): the Guacamole
 * instructions the browser was sent, played by Apache Guacamole's
 * SessionRecording at the pace of their sync timestamps.
 */
export function DesktopPlayer({ cast, label }: { cast: Cast; label: string }) {
  const t = useT();
  const viewRef = useRef<HTMLDivElement>(null);
  const recRef = useRef<Guacamole.SessionRecording | null>(null);
  const [playing, setPlaying] = useState(false);
  const [position, setPosition] = useState(0);
  const [duration, setDuration] = useState(0);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const text = cast.events.filter((e) => e.kind === 'o').map((e) => e.data).join('');
    const rec = new GuacamoleLib.SessionRecording(new Blob([text], { type: 'text/plain' }));
    recRef.current = rec;
    const display = rec.getDisplay();
    const el = display.getElement();
    el.classList.add('desk-display');
    view.appendChild(el);
    const fit = () => {
      display.scale(fitScale(display.getWidth(), display.getHeight(), view.clientWidth, view.clientHeight || 600));
    };
    display.onresize = fit;
    rec.onprogress = (d) => { setDuration(d); };
    rec.onload = () => {
      setDuration(rec.getDuration());
      rec.play();
    };
    rec.onerror = () => { setFailed(true); };
    rec.onplay = () => { setPlaying(true); };
    rec.onpause = () => { setPlaying(false); };
    rec.onseek = (p) => { setPosition(p); };
    rec.connect();
    let observer: ResizeObserver | undefined;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(fit);
      observer.observe(view);
    }
    return () => {
      observer?.disconnect();
      rec.onprogress = rec.onload = rec.onplay = rec.onpause = null;
      rec.onerror = null;
      rec.onseek = null;
      rec.pause();
      rec.abort();
      if (el.parentNode === view) view.removeChild(el);
      recRef.current = null;
    };
  }, [cast]);

  if (failed) {
    return (
      <p role="alert" className="callout bad">
        {t('rec.damaged')}
      </p>
    );
  }
  return (
    <div className="desk-player" aria-label={label}>
      <div className="desk-bar">
        <button
          type="button"
          className="btn"
          onClick={() => {
            const r = recRef.current;
            if (!r) return;
            if (r.isPlaying()) r.pause();
            else r.play();
          }}
        >
          {playing ? t('rec.pause') : t('rec.play')}
        </button>
        <input
          type="range"
          min={0}
          max={Math.max(duration, 1)}
          step={100}
          value={Math.min(position, duration)}
          aria-label={t('rec.position')}
          onChange={(e) => { recRef.current?.seek(Number(e.target.value)); }}
        />
        <span className="d">
          {clock(position)} / {clock(duration)}
        </span>
      </div>
      <div ref={viewRef} className="desk-view replay">
        <Watermark detail={label} />
      </div>
    </div>
  );
}
