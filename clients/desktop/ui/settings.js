// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// The settings window of the BastionOS client: the bastions it opens and
// trusts for launches, and the program of each kind of launch. A local
// page, the only one granted the client's commands. Everything stays in
// this function: WebKitGTK already has globals such as window.ipc.

(() => {
'use strict';

const words = {
  fr: {
    title: 'Réglages',
    bastions: 'Bastions',
    bastionsHint: 'Les consoles que ce client ouvre. Seuls ces bastions peuvent ouvrir vos logiciels.',
    name: 'Nom (facultatif)',
    add: 'Vérifier et ajouter',
    open: 'Ouvrir',
    remove: 'Retirer',
    current: 'ouvert',
    none: 'Aucun bastion : ajoutez l’adresse de votre console.',
    checking: 'Vérification…',
    added: 'Bastion ajouté. Enregistrez pour le garder.',
    programs: 'Logiciels',
    programsHint: 'Le logiciel ouvert pour chaque type d’accès. Le bastion fournit un ticket à usage unique : aucun mot de passe de compte n’arrive sur ce poste.',
    'kind.ssh': 'Terminal (SSH)',
    'kind.sftp': 'Fichiers (SFTP)',
    'kind.rdp': 'Bureau (RDP, VNC)',
    'kind.database': 'Bases de données',
    path: 'Programme (laisser vide : emplacement habituel)',
    pathCustom: 'Programme à lancer',
    browse: 'Parcourir…',
    args: 'Arguments, un par ligne',
    placeholders:
      'Arguments d’un autre programme : {host} {port} {user} (ticket ou utilisateur#compte@asset), {password} (jeton d’une base, visible dans la liste des processus), {asset} {account} {file} (fichier .rdp).',
    save: 'Enregistrer',
    saved: 'Réglages enregistrés.',
    noTauri: 'Cette page s’ouvre dans le client BastionOS.',
  },
  en: {
    title: 'Settings',
    bastions: 'Bastions',
    bastionsHint: 'The consoles this client opens. Only these bastions can open your programs.',
    name: 'Name (optional)',
    add: 'Check and add',
    open: 'Open',
    remove: 'Remove',
    current: 'open',
    none: 'No bastion: add the address of your console.',
    checking: 'Checking…',
    added: 'Bastion added. Save to keep it.',
    programs: 'Programs',
    programsHint: 'The program opened for each kind of access. The bastion gives a single-use ticket: no account password reaches this computer.',
    'kind.ssh': 'Terminal (SSH)',
    'kind.sftp': 'Files (SFTP)',
    'kind.rdp': 'Desktop (RDP, VNC)',
    'kind.database': 'Databases',
    path: 'Program (empty: the usual place)',
    pathCustom: 'Program to run',
    browse: 'Browse…',
    args: 'Arguments, one per line',
    placeholders:
      'Arguments of another program: {host} {port} {user} (ticket or user#account@asset), {password} (a database token, visible in the process list), {asset} {account} {file} (.rdp file).',
    save: 'Save',
    saved: 'Settings saved.',
    noTauri: 'This page opens in the BastionOS client.',
  },
  de: {
    title: 'Einstellungen',
    bastions: 'Bastions',
    bastionsHint: 'Die Konsolen, die dieser Client öffnet. Nur diese Bastions können Ihre Programme öffnen.',
    name: 'Name (optional)',
    add: 'Prüfen und hinzufügen',
    open: 'Öffnen',
    remove: 'Entfernen',
    current: 'geöffnet',
    none: 'Kein Bastion: Fügen Sie die Adresse Ihrer Konsole hinzu.',
    checking: 'Wird geprüft…',
    added: 'Bastion hinzugefügt. Speichern Sie, um ihn zu behalten.',
    programs: 'Programme',
    programsHint: 'Das Programm, das für jede Art von Zugriff geöffnet wird. Der Bastion liefert ein Einmal-Ticket: Kein Kontopasswort gelangt auf diesen Computer.',
    'kind.ssh': 'Terminal (SSH)',
    'kind.sftp': 'Dateien (SFTP)',
    'kind.rdp': 'Desktop (RDP, VNC)',
    'kind.database': 'Datenbanken',
    path: 'Programm (leer: der übliche Ort)',
    pathCustom: 'Auszuführendes Programm',
    browse: 'Durchsuchen…',
    args: 'Argumente, eines pro Zeile',
    placeholders:
      'Argumente eines anderen Programms: {host} {port} {user} (Ticket oder benutzer#konto@asset), {password} (Token einer Datenbank, in der Prozessliste sichtbar), {asset} {account} {file} (.rdp-Datei).',
    save: 'Speichern',
    saved: 'Einstellungen gespeichert.',
    noTauri: 'Diese Seite öffnet sich im BastionOS-Client.',
  },
  it: {
    title: 'Impostazioni',
    bastions: 'Bastion',
    bastionsHint: 'Le console che questo client apre. Solo questi bastion possono aprire i vostri programmi.',
    name: 'Nome (facoltativo)',
    add: 'Verifica e aggiungi',
    open: 'Apri',
    remove: 'Rimuovi',
    current: 'aperto',
    none: 'Nessun bastion: aggiungete l’indirizzo della vostra console.',
    checking: 'Verifica in corso…',
    added: 'Bastion aggiunto. Salvate per conservarlo.',
    programs: 'Programmi',
    programsHint: 'Il programma aperto per ogni tipo di accesso. Il bastion fornisce un ticket monouso: nessuna password di account arriva su questo computer.',
    'kind.ssh': 'Terminale (SSH)',
    'kind.sftp': 'File (SFTP)',
    'kind.rdp': 'Desktop (RDP, VNC)',
    'kind.database': 'Database',
    path: 'Programma (vuoto: posizione abituale)',
    pathCustom: 'Programma da avviare',
    browse: 'Sfoglia…',
    args: 'Argomenti, uno per riga',
    placeholders:
      'Argomenti di un altro programma: {host} {port} {user} (ticket o utente#account@asset), {password} (token di un database, visibile nell’elenco dei processi), {asset} {account} {file} (file .rdp).',
    save: 'Salva',
    saved: 'Impostazioni salvate.',
    noTauri: 'Questa pagina si apre nel client BastionOS.',
  },
  es: {
    title: 'Ajustes',
    bastions: 'Bastiones',
    bastionsHint: 'Las consolas que abre este cliente. Solo estos bastiones pueden abrir sus programas.',
    name: 'Nombre (opcional)',
    add: 'Comprobar y añadir',
    open: 'Abrir',
    remove: 'Quitar',
    current: 'abierto',
    none: 'Ningún bastión: añada la dirección de su consola.',
    checking: 'Comprobando…',
    added: 'Bastión añadido. Guarde para conservarlo.',
    programs: 'Programas',
    programsHint: 'El programa que se abre para cada tipo de acceso. El bastión entrega un ticket de un solo uso: ninguna contraseña de cuenta llega a este equipo.',
    'kind.ssh': 'Terminal (SSH)',
    'kind.sftp': 'Archivos (SFTP)',
    'kind.rdp': 'Escritorio (RDP, VNC)',
    'kind.database': 'Bases de datos',
    path: 'Programa (vacío: la ubicación habitual)',
    pathCustom: 'Programa que se ejecuta',
    browse: 'Examinar…',
    args: 'Argumentos, uno por línea',
    placeholders:
      'Argumentos de otro programa: {host} {port} {user} (ticket o usuario#cuenta@asset), {password} (token de una base de datos, visible en la lista de procesos), {asset} {account} {file} (archivo .rdp).',
    save: 'Guardar',
    saved: 'Ajustes guardados.',
    noTauri: 'Esta página se abre en el cliente BastionOS.',
  },
  pt: {
    title: 'Definições',
    bastions: 'Bastiões',
    bastionsHint: 'As consolas que este cliente abre. Só estes bastiões podem abrir os seus programas.',
    name: 'Nome (opcional)',
    add: 'Verificar e adicionar',
    open: 'Abrir',
    remove: 'Remover',
    current: 'aberto',
    none: 'Nenhum bastião: adicione o endereço da sua consola.',
    checking: 'A verificar…',
    added: 'Bastião adicionado. Guarde para o manter.',
    programs: 'Programas',
    programsHint: 'O programa aberto para cada tipo de acesso. O bastião fornece um bilhete de utilização única: nenhuma palavra-passe de conta chega a este computador.',
    'kind.ssh': 'Terminal (SSH)',
    'kind.sftp': 'Ficheiros (SFTP)',
    'kind.rdp': 'Ambiente de trabalho (RDP, VNC)',
    'kind.database': 'Bases de dados',
    path: 'Programa (vazio: a localização habitual)',
    pathCustom: 'Programa a executar',
    browse: 'Procurar…',
    args: 'Argumentos, um por linha',
    placeholders:
      'Argumentos de outro programa: {host} {port} {user} (bilhete ou utilizador#conta@asset), {password} (token de uma base de dados, visível na lista de processos), {asset} {account} {file} (ficheiro .rdp).',
    save: 'Guardar',
    saved: 'Definições guardadas.',
    noTauri: 'Esta página abre-se no cliente BastionOS.',
  },
};
const lang = ((l) => (l in words ? l : 'en'))((navigator.language || 'en').toLowerCase().slice(0, 2));
const t = (k) => words[lang][k] ?? k;
document.documentElement.lang = lang;

const ipc = window.__TAURI_INTERNALS__;
const invoke = (cmd, args) => (ipc ? ipc.invoke(cmd, args ?? {}) : Promise.reject(new Error(t('noTauri'))));

let view = null;

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) e.append(c);
  return e;
}

function status(id, text, kind) {
  const s = document.getElementById(id);
  s.textContent = text;
  s.className = `status${kind ? ` ${kind}` : ''}`;
}

function drawBastions() {
  const ul = document.getElementById('bastions');
  ul.replaceChildren();
  const s = view.settings;
  if (s.bastions.length === 0) ul.append(el('li', {}, el('span', { class: 'hint' }, t('none'))));
  s.bastions.forEach((b, i) => {
    const current = (s.current ?? s.bastions[0]?.url) === b.url;
    ul.append(
      el(
        'li',
        {},
        el('div', { class: 'what' }, el('b', {}, b.name), el('span', { class: 'mono' }, b.url)),
        current ? el('span', { class: 'current' }, t('current')) : '',
        el('button', { type: 'button', onclick: () => openBastion(b.url) }, t('open')),
        el('button', { type: 'button', class: 'link', onclick: () => { s.bastions.splice(i, 1); drawBastions(); } }, t('remove')),
      ),
    );
  });
}

function drawPrograms() {
  const box = document.getElementById('programs');
  box.replaceChildren();
  for (const kind of ['ssh', 'sftp', 'rdp', 'database']) {
    const choice = view.settings.programs[kind] ?? (view.settings.programs[kind] = { preset: '' });
    const presets = view.presets[kind];
    if (!choice.preset) choice.preset = presets[0].id;
    const select = el('select', { id: `p-${kind}` });
    for (const p of presets) {
      const o = el('option', { value: p.id }, p.name);
      if (p.id === choice.preset) o.selected = true;
      select.append(o);
    }
    const detail = el('div', { class: 'detail' });
    const drawDetail = () => {
      detail.replaceChildren();
      const custom = choice.preset === 'custom';
      const usesOpen = view.platform === 'macos' && !['dbeaver', 'custom'].includes(choice.preset);
      if (!usesOpen && !(kind === 'ssh' && view.platform !== 'windows' && choice.preset !== 'custom')) {
        const path = el('input', { type: 'text', spellcheck: 'false', placeholder: custom ? t('pathCustom') : t('path') });
        path.value = choice.path ?? '';
        path.addEventListener('input', () => { choice.path = path.value || undefined; });
        const browse = el('button', { type: 'button', onclick: async () => {
          const p = await invoke('pick_program');
          if (p) { path.value = p; choice.path = p; }
        } }, t('browse'));
        detail.append(el('div', { class: 'row' }, path, browse));
      }
      if (custom) {
        const args = el('textarea', { spellcheck: 'false', placeholder: t('args') });
        args.value = (choice.args ?? []).join('\n');
        args.addEventListener('input', () => { choice.args = args.value.split('\n').map((a) => a.trim()).filter(Boolean); });
        detail.append(args);
      }
    };
    select.addEventListener('change', () => { choice.preset = select.value; drawDetail(); });
    drawDetail();
    box.append(el('div', { class: 'prog' }, el('label', { for: `p-${kind}` }, t(`kind.${kind}`)), select, detail));
  }
}

async function openBastion(url) {
  try {
    await save(false);
    await invoke('open_bastion', { url });
  } catch (e) {
    status('save-status', String(e), 'bad');
  }
}

async function save(say = true) {
  view.settings = await invoke('save_settings', { settings: view.settings });
  drawBastions();
  if (say) status('save-status', t('saved'), 'ok');
}

async function main() {
  for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.dataset.t);
  for (const n of document.querySelectorAll('[data-ph]')) n.placeholder = t(n.dataset.ph);
  try {
    view = await invoke('get_settings');
  } catch (e) {
    status('save-status', String(e), 'bad');
    return;
  }
  document.getElementById('version').textContent = `v${view.version}`;
  drawBastions();
  drawPrograms();
  document.getElementById('add').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const url = document.getElementById('add-url').value;
    const name = document.getElementById('add-name').value.trim();
    status('add-status', t('checking'));
    try {
      const u = await invoke('check_bastion', { url });
      if (!view.settings.bastions.some((b) => b.url === u)) view.settings.bastions.push({ name: name || new URL(u).host, url: u });
      if (!view.settings.current) view.settings.current = u;
      document.getElementById('add-url').value = '';
      document.getElementById('add-name').value = '';
      drawBastions();
      status('add-status', t('added'), 'ok');
    } catch (e) {
      status('add-status', String(e), 'bad');
    }
  });
  document.getElementById('save').addEventListener('click', () => {
    save().catch((e) => status('save-status', String(e), 'bad'));
  });
}

main();
})();
