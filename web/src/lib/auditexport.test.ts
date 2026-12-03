// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { authsOf, validEndpoint } from './auditexport';

describe('audit export destinations', () => {
  it('accepts JetStream endpoints over TLS, plain only on loopback', () => {
    expect(validEndpoint('jetstream', 'tls://nats.example.com:4222')).toBe(true);
    expect(validEndpoint('jetstream', 'tls://nats.example.com')).toBe(true);
    expect(validEndpoint('jetstream', 'nats://127.0.0.1:4222')).toBe(true);
    expect(validEndpoint('jetstream', 'nats://nats.example.com:4222')).toBe(false);
    expect(validEndpoint('jetstream', 'https://nats.example.com')).toBe(false);
    expect(validEndpoint('jetstream', 'tls://user:pw@nats.example.com:4222')).toBe(false);
    expect(validEndpoint('jetstream', 'tls://nats.example.com:70000')).toBe(false);
  });

  it('offers a credentials file only for JetStream', () => {
    expect(authsOf('jetstream')).toContain('creds');
    expect(authsOf('jetstream')).not.toContain('api_key');
    expect(authsOf('elasticsearch')).not.toContain('creds');
    expect(authsOf('syslog')).toEqual(['none']);
  });
});
