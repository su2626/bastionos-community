// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { ButtonHTMLAttributes, ReactNode, Ref } from 'react';
import { ICONS, type IconId } from './icons';

/** A stroke symbol of the interface, drawn for BastionOS on a 24 unit grid. */
export function Icon({ id, size = 16 }: { id: IconId; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICONS[id]} />
    </svg>
  );
}

interface IconBtnProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'aria-label'> {
  id: IconId;
  /** What the button does: its tooltip, and its name for screen readers. */
  label: string;
  size?: number;
  children?: ReactNode;
  ref?: Ref<HTMLButtonElement>;
}

/** A button that is a symbol; its label shows on hover. */
export function IconBtn({ id, label, title, size, className, children, ref, ...rest }: IconBtnProps) {
  return (
    <button type="button" ref={ref} className={`ib${className ? ` ${className}` : ''}`} title={title ?? label} aria-label={label} {...rest}>
      <Icon id={id} {...(size ? { size } : {})} />
      {children}
    </button>
  );
}
