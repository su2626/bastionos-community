// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/** A folder of the computer in memory, as window.showDirectoryPicker gives it: a string is a file, an object a folder. */
export interface Tree {
  [name: string]: string | Tree;
}

const missing = () => new DOMException('missing', 'NotFoundError');

export function folderHandle(name: string, tree: Tree): FileSystemDirectoryHandle {
  const file = (n: string) => ({
    kind: 'file',
    name: n,
    getFile: () => Promise.resolve(new File([tree[n] as string], n, { lastModified: Date.UTC(2026, 11, 1) })),
    createWritable: () => {
      const parts: ArrayBuffer[] = [];
      return Promise.resolve({
        write: (b: ArrayBuffer) => { parts.push(b); return Promise.resolve(); },
        close: () => { tree[n] = parts.map((p) => new TextDecoder().decode(p)).join(''); return Promise.resolve(); },
        abort: () => Promise.resolve(),
      });
    },
  });
  const handle = {
    kind: 'directory',
    name,
    getDirectoryHandle: (n: string, o?: { create?: boolean }) => {
      if (tree[n] === undefined && o?.create) tree[n] = {};
      const t = tree[n];
      return typeof t === 'object' ? Promise.resolve(folderHandle(n, t)) : Promise.reject(missing());
    },
    getFileHandle: (n: string, o?: { create?: boolean }) => {
      if (tree[n] === undefined && o?.create) tree[n] = '';
      return typeof tree[n] === 'string' ? Promise.resolve(file(n)) : Promise.reject(missing());
    },
    removeEntry: (n: string) => { Reflect.deleteProperty(tree, n); return Promise.resolve(); },
    values: async function* () {
      for (const [n, t] of Object.entries(tree)) yield await Promise.resolve(typeof t === 'string' ? file(n) : folderHandle(n, t));
    },
  };
  return handle as unknown as FileSystemDirectoryHandle;
}
