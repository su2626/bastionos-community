// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { generateKeyPair, keyFileName, menuCommand, NoKeyGeneration, openSshKeyPair } from './sshKeys';

const hex = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));

describe('SSH keys made by the browser', () => {
  it('writes the files OpenSSH writes', () => {
    // Test 1 of RFC 8032 §7.1; ssh-keygen -y reads the
    // expected private key back.
    const k = openSshKeyPair(
      hex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
      hex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
      'laptop',
      0x01020304,
    );
    expect(k.publicKey).toBe('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea');
    const lines = k.privateKey.split('\n');
    expect(lines.slice(1, -2).join('\n')).toMatchInlineSnapshot(`
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
      QyNTUxOQAAACDXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGgAAAJABAgMEAQID
      BAAAAAtzc2gtZWQyNTUxOQAAACDXWpgBgrEKt9VL/tPJZAc6DuFy89qmIyWvAhpo9wdRGg
      AAAECdYbGd7/1aYLqESvSS7CzEREnFaXsyaRlwO6wDHK5/YNdamAGCsQq31Uv+08lkBzoO
      4XLz2qYjJa8CGmj3B1EaAAAABmxhcHRvcAECAwQFBgc="
    `);
    expect(lines.slice(-2)).toEqual(['-----END OPENSSH PRIVATE KEY-----', '']);
    expect(lines[0]).toBe('-----BEGIN OPENSSH PRIVATE KEY-----');
  });

  it('makes a new key each time', async () => {
    const [a, b] = [await generateKeyPair('x'), await generateKeyPair('x')];
    expect(a.publicKey).toMatch(/^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$/);
    expect(a.publicKey).not.toBe(b.publicKey);
  });

  it('says when the browser cannot', async () => {
    vi.spyOn(crypto.subtle, 'generateKey').mockRejectedValueOnce(new DOMException('no', 'NotSupportedError'));
    await expect(generateKeyPair('x')).rejects.toBeInstanceOf(NoKeyGeneration);
  });

  it('names the file after the key', () => {
    expect(keyFileName('Portable de Zoé')).toBe('bastionos-Portable-de-Zoe.key');
    expect(keyFileName('../..')).toBe('bastionos-ssh.key');
  });

  it('gives the command of the menu', () => {
    expect(menuCommand('alice', { port: 2222 }, 'bastion.local', 'k.key')).toBe('ssh -i k.key -p 2222 alice@bastion.local');
    expect(menuCommand('a@corp', { host: 'gw', port: 22 }, 'x')).toBe("ssh 'a@corp'@gw");
  });
});
