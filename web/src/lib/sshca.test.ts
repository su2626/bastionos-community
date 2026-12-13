// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { ansiblePlaybook, networkCommand, pasteCommand, SCRIPT_FILE } from './sshca';

describe('server setup for SSH certificates', () => {
  it('downloads the script from the console', () => {
    expect(networkCommand('https://bastion.example/', 'o1')).toBe('curl -fsSL https://bastion.example/api/v1/ssh-ca/o1/setup.sh | sudo sh');
  });
  it('pastes the script as a quoted here-document', () => {
    const cmd = pasteCommand("#!/bin/sh\necho '$HOME'\n");
    expect(cmd).toBe("sudo sh <<'BASTIONOS_SSH_CA'\n#!/bin/sh\necho '$HOME'\nBASTIONOS_SSH_CA\n");
  });
  it('never ends the here-document inside the script', () => {
    const cmd = pasteCommand('a\nBASTIONOS_SSH_CA\nb');
    expect(cmd.startsWith("sudo sh <<'BASTIONOS_SSH_CA_'\n")).toBe(true);
    expect(cmd.endsWith('\nBASTIONOS_SSH_CA_\n')).toBe(true);
  });
  it('runs the saved script from Ansible', () => {
    expect(ansiblePlaybook()).toContain(`ansible.builtin.script: ${SCRIPT_FILE}`);
    expect(ansiblePlaybook()).toContain('become: true');
  });
});
