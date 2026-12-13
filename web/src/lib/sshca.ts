// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Asset } from './inventory';

/** An organization's SSH certificate authority (ADR-0120). */
export interface SSHCA {
  public_key: string;
  sha256: string;
  setup_script: string;
  created?: boolean;
}

export function offersSSH(asset: Asset): boolean {
  return asset.protocols.some((p) => p.name === 'ssh');
}

/** Where a server downloads the script from: the console's own address. */
export function setupURL(origin: string, org: string): string {
  return `${origin.replace(/\/+$/, '')}/api/v1/ssh-ca/${org}/setup.sh`;
}

/** The command that downloads the script and runs it as root. */
export function networkCommand(origin: string, org: string): string {
  return `curl -fsSL ${setupURL(origin, org)} | sudo sh`;
}

/**
 * The script as one command to paste: a here-document whose end marker the
 * script never holds, run by sh as root.
 */
export function pasteCommand(script: string): string {
  let marker = 'BASTIONOS_SSH_CA';
  while (script.split('\n').includes(marker)) marker += '_';
  return `sudo sh <<'${marker}'\n${script.replace(/\n+$/, '')}\n${marker}\n`;
}

/** The file name the script is saved under, next to the playbook. */
export const SCRIPT_FILE = 'bastionos-ssh-ca.sh';

/** An Ansible playbook that runs the script on every host of the inventory. */
export function ansiblePlaybook(): string {
  return [
    '# bastionos-ssh-ca.yml: ansible-playbook -i inventory bastionos-ssh-ca.yml',
    '- name: Trust the BastionOS SSH certificate authority',
    '  hosts: all',
    '  become: true',
    '  gather_facts: false',
    '  tasks:',
    '    - name: Add the authority to sshd and reload it',
    `      ansible.builtin.script: ${SCRIPT_FILE}`,
    '      register: bastionos_ssh_ca',
    "      changed_when: \"'already in' not in bastionos_ssh_ca.stdout\"",
    '',
  ].join('\n');
}
