// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useCallback, useEffect, useSyncExternalStore } from 'react';
import { useLocation, useNavigate } from 'react-router';
import type { Key } from './messages';
import { useApprovalCount } from './approvals';
import { useAccessWorkflow } from './accessRequests';
import { useSecretsAutopilot } from './rotationSchedules';
import { useCompliance } from './compliance';
import { useDiscovery } from './discovery';
import { useLicense } from './license';
import { useOperations } from './operations';
import { useSecurity } from './security';
import { useIsAdmin, useSession } from './session';

/*
 * The navigation of the console, shared by both skins (ADR-0015): a few
 * spaces, each with its own sections, and a selector to go from one to
 * the other. Only the frame differs between the skins (Shell.tsx for the
 * console, Classic.tsx for the classic layout); what is listed, and for
 * whom, is decided here once.
 */

export type SpaceId = 'work' | 'console' | 'audit';

export type IconName =
  | 'dash'
  | 'home'
  | 'term'
  | 'adhoc'
  | 'shares'
  | 'databases'
  | 'desktops'
  | 'assets'
  | 'rules'
  | 'commands'
  | 'masking'
  | 'clipboard'
  | 'history'
  | 'sessions'
  | 'audit'
  | 'settings'
  | 'license'
  | 'branding'
  | 'orgs'
  | 'accounts'
  | 'zones'
  | 'connectors'
  | 'relays'
  | 'users'
  | 'roles'
  | 'supervision'
  | 'directories'
  | 'providers'
  | 'groups'
  | 'work'
  | 'console'
  | 'inspect'
  | 'panic'
  | 'requests'
  | 'workflows'
  | 'rotations'
  | 'discovery'
  | 'reviews'
  | 'recert'
  | 'compliance'
  | 'operations'
  | 'alerts'
  | 'security';

export interface NavItem {
  /** Three-letter code of the console rail. */
  code: string;
  /** Short label of the console rail. */
  label: Key;
  /** Label of the classic menu and of the breadcrumb. */
  title: Key;
  icon: IconName;
  to: string;
  end?: boolean;
  /** Opens in a new browser tab (the terminal space). */
  newTab?: boolean;
  /** Things waiting behind the link, shown beside it. */
  count?: string;
}

export interface NavSection {
  title?: Key;
  items: NavItem[];
}

export interface NavSpace {
  id: SpaceId;
  code: string;
  title: Key;
  hint: Key;
  icon: IconName;
  sections: NavSection[];
}

/** The settings, at the foot of every space. */
export const SETTINGS: NavItem = { code: 'PAR', label: 'rail.settings', title: 'cls.settings', icon: 'settings', to: '/settings' };

/** The spaces the caller may open, each with only the items they may see. */
export function useSpaces(): NavSpace[] {
  const admin = useIsAdmin();
  const { permissions } = useSession();
  const has = (p: string, installation = 'installation:organizations:read') => permissions.has(p) || permissions.has(installation);
  const audit = has('audit:read', 'installation:audit:read');
  const policies = has('policies:read');
  const sessions = has('sessions:read');
  const recordings = has('recordings:read', 'installation:audit:read');
  const license = permissions.has('installation:license:read');
  const branding = permissions.has('installation:branding:write');
  const auditExport = permissions.has('installation:audit-export:read');
  // SMS alerts (Enterprise Standard, ADR-0101): shown while the license
  // opens them, to whoever reads them.
  const canAlerts = permissions.has('installation:alerts:read');
  const lic = useLicense(canAlerts && license);
  const smsAlerts = canAlerts && (!license || lic.data?.features.includes('sms-alerts') === true);
  // High availability (ADR-0144): its hosts and joining a new one.
  const ha = permissions.has('installation:ha:manage');
  const organizations = permissions.has('installation:organizations:read');
  const accounts = has('accounts:read');
  const users = has('members:read', 'installation:users:read');
  const groups = has('groups:read');
  const roles = has('roles:read');
  const inventory = has('assets:read');
  const directories = has('directories:read');
  const providers = has('identity_providers:read');
  // Sign-in rules (ADR-0137): the installation's, for who reads its users.
  const signIn = permissions.has('installation:users:read');
  // E-mail notifications (ADR-0157): who of the organization is told of what.
  const notifications = has('organization:update');
  const panic = ['panic:freeze', 'panic:lift', 'installation:panic:read', 'installation:panic:freeze'].some((p) => permissions.has(p));
  // Access Workflow (premium, ADR-0075): shown when the installation
  // reaches the module, still readable once the license ends.
  const workflow = useAccessWorkflow() !== undefined;
  const workflows = workflow && (permissions.has('access_requests:read') || permissions.has('access_requests:configure'));
  // Secrets Autopilot (premium, ADR-0077), the same way.
  const rotations = useSecretsAutopilot() !== undefined && (permissions.has('accounts:read') || permissions.has('secrets:write'));
  // Infrastructure Discovery (premium, ADR-0078), the same way.
  const discovery = useDiscovery() !== undefined && inventory;
  // Compliance Center (premium, ADR-0079): any member may be named a
  // reviewer, so the reviews show to all; the campaigns and the evidence
  // packs to those who read or manage compliance.
  const recert = useCompliance() !== undefined;
  const compliance =
    recert && (permissions.has('compliance:read') || permissions.has('compliance:manage') || permissions.has('recordings:export'));
  // Operations & HA (premium, ADR-0080): the installation's, for those
  // who read or manage its operations.
  // Background tasks (ADR-0128): every edition.
  const tasks = permissions.has('installation:operations:read');
  const operations =
    useOperations() !== undefined && (permissions.has('installation:operations:read') || permissions.has('installation:operations:manage'));
  // Security Intelligence (premium, ADR-0087): the organization's
  // detections, in the audit space, for those who read or manage them.
  const security = useSecurity() !== undefined && (permissions.has('security:read') || permissions.has('security:manage'));
  const waiting = useApprovalCount();
  const pick = (items: (NavItem | false)[]) => items.filter((i): i is NavItem => i !== false);
  const spaces: NavSpace[] = [
    {
      id: 'work',
      code: 'TRV',
      title: 'nav.space.work',
      hint: 'nav.hint.work',
      icon: 'work',
      sections: [
        {
          title: 'nav.sec.connect',
          items: [
            { code: 'ACC', label: 'rail.home', title: 'cls.home', icon: 'home', to: '/', end: true },
            { code: 'TRM', label: 'rail.terminal', title: 'cls.terminal', icon: 'term', to: '/terminal', newTab: true },
            { code: 'BDD', label: 'rail.databases', title: 'cls.databases', icon: 'databases', to: '/databases' },
          ],
        },
        {
          title: 'nav.sec.tools',
          items: [
            { code: 'ADH', label: 'rail.adhoc', title: 'cls.adhoc', icon: 'adhoc', to: '/adhoc' },
            { code: 'PRT', label: 'rail.shares', title: 'cls.shares', icon: 'shares', to: '/shares' },
          ],
        },
        {
          title: 'nav.sec.approvals',
          items: pick([
            { code: 'APP', label: 'rail.approvals', title: 'cls.approvals', icon: 'reviews', to: '/approvals', ...(waiting.n > 0 ? { count: `${String(waiting.n)}${waiting.more ? '+' : ''}` } : {}) },
            workflow && { code: 'DEM', label: 'rail.requests', title: 'cls.requests', icon: 'requests', to: '/requests' },
            { code: 'VAL', label: 'rail.reviews', title: 'cls.reviews', icon: 'reviews', to: '/command-reviews' },
            { code: 'COX', label: 'rail.signInReviews', title: 'srev.title', icon: 'reviews', to: '/sign-in-reviews' },
            recert && { code: 'REV', label: 'rail.accessReviews', title: 'cls.accessReviews', icon: 'recert', to: '/access-reviews' },
          ]),
        },
      ],
    },
  ];
  if (admin) {
    spaces.push({
      id: 'console',
      code: 'CON',
      title: 'nav.space.console',
      hint: 'nav.hint.console',
      icon: 'console',
      sections: [
        { items: pick([inventory && { code: 'TAB', label: 'rail.dash', title: 'cls.dash', icon: 'dash', to: '/admin', end: true }]) },
        {
          title: 'cls.resources',
          items: pick([
            inventory && { code: 'AST', label: 'rail.assets', title: 'cls.assets', icon: 'assets', to: '/admin/assets' },
            accounts && { code: 'CPT', label: 'rail.accounts', title: 'cls.accounts', icon: 'accounts', to: '/admin/accounts' },
            rotations && { code: 'ROT', label: 'rail.rotations', title: 'cls.rotations', icon: 'rotations', to: '/admin/rotation-schedules' },
            discovery && { code: 'DEC', label: 'rail.discovery', title: 'cls.discovery', icon: 'discovery', to: '/admin/discovery' },
            inventory && { code: 'ZON', label: 'rail.zones', title: 'cls.zones', icon: 'zones', to: '/admin/zones' },
            inventory && { code: 'CNX', label: 'rail.connectors', title: 'cls.connectors', icon: 'connectors', to: '/admin/connectors' },
            inventory && { code: 'RLS', label: 'rail.relays', title: 'cls.relays', icon: 'relays', to: '/admin/relays' },
          ]),
        },
        {
          title: 'cls.identities',
          items: pick([
            users && { code: 'UTI', label: 'rail.users', title: 'cls.users', icon: 'users', to: '/admin/users' },
            groups && { code: 'GRP', label: 'rail.groups', title: 'cls.groups', icon: 'groups', to: '/admin/groups' },
            roles && { code: 'ROL', label: 'rail.roles', title: 'cls.roles', icon: 'roles', to: '/admin/roles' },
            roles && { code: 'SUP', label: 'rail.supervision', title: 'cls.supervision', icon: 'supervision', to: '/admin/supervision' },
            directories && { code: 'ANN', label: 'rail.directories', title: 'cls.directories', icon: 'directories', to: '/admin/directories' },
            providers && { code: 'SSO', label: 'rail.providers', title: 'cls.providers', icon: 'providers', to: '/admin/identity-providers' },
            signIn && { code: 'RCX', label: 'rail.signInRules', title: 'sir.title', icon: 'rules', to: '/admin/sign-in-rules' },
          ]),
        },
        {
          title: 'cls.access',
          items: pick([
            policies && { code: 'POL', label: 'rail.rules', title: 'cls.rules', icon: 'rules', to: '/admin/policies' },
            policies && { code: 'CMD', label: 'rail.commandRules', title: 'cls.commandRules', icon: 'commands', to: '/admin/command-policies' },
            policies && { code: 'MSQ', label: 'rail.maskingRules', title: 'cls.maskingRules', icon: 'masking', to: '/admin/masking-policies' },
            policies && { code: 'PPR', label: 'rail.clipboardRules', title: 'cls.clipboardRules', icon: 'clipboard', to: '/admin/clipboard-policies' },
            workflows && { code: 'APR', label: 'rail.workflows', title: 'cls.workflows', icon: 'workflows', to: '/admin/approval-workflows' },
            notifications && { code: 'NOT', label: 'rail.notifications', title: 'cls.notifications', icon: 'alerts', to: '/admin/notifications' },
            compliance && { code: 'CNF', label: 'rail.compliance', title: 'cls.compliance', icon: 'compliance', to: '/admin/compliance' },
          ]),
        },
        {
          title: 'cls.system',
          items: pick([
            organizations && { code: 'ORG', label: 'rail.orgs', title: 'org.title', icon: 'orgs', to: '/admin/organizations' },
            license && { code: 'LIC', label: 'rail.license', title: 'cls.license', icon: 'license', to: '/admin/license' },
            branding && { code: 'MRQ', label: 'rail.branding', title: 'cls.branding', icon: 'branding', to: '/admin/branding' },
            tasks && { code: 'TAC', label: 'rail.tasks', title: 'cls.tasks', icon: 'history', to: '/admin/tasks' },
            operations && { code: 'EXL', label: 'rail.operations', title: 'cls.operations', icon: 'operations', to: '/admin/operations' },
            ha && { code: 'HA', label: 'rail.ha', title: 'cls.ha', icon: 'operations', to: '/admin/high-availability' },
            smsAlerts && { code: 'SMS', label: 'rail.smsAlerts', title: 'cls.smsAlerts', icon: 'alerts', to: '/admin/sms-alerts' },
            panic && { code: 'PAN', label: 'rail.panic', title: 'cls.panic', icon: 'panic', to: '/panic' },
          ]),
        },
      ],
    });
    // The audit space (EP-AUD-02): the overview first, then what happened
    // in the sessions, then the journal by kind, then its exports.
    const overview = pick([audit && { code: 'TDB', label: 'rail.auditOverview', title: 'cls.auditOverview', icon: 'dash', to: '/admin/audit-overview' }]);
    const inSessions = pick([
      sessions && { code: 'SES', label: 'rail.sessions', title: 'cls.sessions', icon: 'sessions', to: '/admin/sessions' },
      sessions && { code: 'CDE', label: 'rail.commands', title: 'cls.commands', icon: 'history', to: '/admin/commands' },
      audit && { code: 'TRF', label: 'rail.auditTransfers', title: 'cls.auditTransfers', icon: 'shares', to: '/admin/audit/transfers' },
      recordings && { code: 'RCH', label: 'rail.recordingSearch', title: 'cls.recordingSearch', icon: 'inspect', to: '/admin/recording-search' },
    ]);
    const journal = pick([
      audit && { code: 'LOG', label: 'rail.auditLogins', title: 'cls.auditLogins', icon: 'users', to: '/admin/audit/logins' },
      audit && { code: 'CHG', label: 'rail.auditChanges', title: 'cls.auditChanges', icon: 'history', to: '/admin/audit/changes' },
      audit && { code: 'ACS', label: 'rail.auditAccess', title: 'cls.auditAccess', icon: 'rules', to: '/admin/audit/access' },
      audit && { code: 'JRN', label: 'rail.auditLog', title: 'cls.auditLog', icon: 'audit', to: '/admin/audit', end: true },
    ]);
    const reports = pick([
      auditExport && { code: 'EXP', label: 'rail.auditExport', title: 'cls.auditExport', icon: 'audit', to: '/admin/audit-export' },
      security && { code: 'DET', label: 'rail.security', title: 'cls.security', icon: 'security', to: '/admin/security' },
    ]);
    if (overview.length + inSessions.length + journal.length + reports.length > 0) {
      spaces.push({
        id: 'audit',
        code: 'AUD',
        title: 'nav.space.audit',
        hint: 'nav.hint.audit',
        icon: 'inspect',
        sections: [
          { title: 'nav.sec.overview', items: overview },
          { title: 'nav.sec.sessions', items: inSessions },
          { title: 'nav.sec.journal', items: journal },
          { title: 'nav.sec.reports', items: reports },
        ],
      });
    }
  }
  return spaces.map((s) => ({ ...s, sections: s.sections.filter((x) => x.items.length > 0) })).filter((s) => s.sections.length > 0);
}

/** The space a path belongs to; none for pages shared by all (settings). */
export function spaceOfPath(pathname: string): SpaceId | undefined {
  if (pathname === '/admin/audit' || pathname.startsWith('/admin/audit/') || pathname === '/admin/audit-overview' || pathname === '/admin/audit-export' || pathname === '/admin/security' || pathname === '/admin/commands' || pathname === '/admin/recording-search' || pathname.startsWith('/admin/sessions')) return 'audit';
  if (pathname === '/admin' || pathname.startsWith('/admin/') || pathname === '/panic') return 'console';
  if (pathname === '/' || /^\/(terminal|connect|databases|desktops|adhoc|shares|requests|command-reviews|sign-in-reviews|access-reviews|approvals)(\/|$)/.test(pathname)) return 'work';
  return undefined;
}

/** The item a path shows, the longest match winning (an asset's page is under Assets). */
export function itemOfPath(spaces: NavSpace[], pathname: string): { space: NavSpace; section: NavSection; item: NavItem; exact: boolean } | undefined {
  let best: { space: NavSpace; section: NavSection; item: NavItem; exact: boolean } | undefined;
  for (const space of spaces)
    for (const section of space.sections)
      for (const item of section.items) {
        const exact = pathname === item.to;
        const under = !item.end && item.to !== '/' && pathname.startsWith(`${item.to}/`);
        if ((exact || under) && (!best || item.to.length > best.item.to.length)) best = { space, section, item, exact };
      }
  // The connect page is reached from "my access".
  if (!best && pathname.startsWith('/connect')) {
    const work = spaces.find((s) => s.id === 'work');
    const section = work?.sections[0];
    const item = section?.items.find((i) => i.to === '/terminal');
    if (work && section && item) best = { space: work, section, item, exact: false };
  }
  return best;
}

/*
 * What the menu remembers, per user and per browser: the last space opened
 * (for pages shared by all spaces) and whether the menu is collapsed. It is
 * a convenience: without storage, the menu opens expanded on the workspace.
 */
interface NavMemory {
  space?: SpaceId;
  collapsed?: boolean;
  /** Titles of the sections folded to their heading; Système by default. */
  shut?: string[];
}

/** Folded until opened: what is set up once, so that the menu fits a laptop screen. */
const SHUT_BY_DEFAULT = ['cls.system'];

const listeners = new Set<() => void>();
const cache = new Map<string, NavMemory>();

function storageKey(user: string): string {
  return `bastionos.nav.${user}`;
}

function readMemory(user: string): NavMemory {
  const hit = cache.get(user);
  if (hit) return hit;
  let mem: NavMemory = {};
  try {
    const raw = localStorage.getItem(storageKey(user));
    if (raw) {
      const v = JSON.parse(raw) as NavMemory;
      mem = {
        ...(v.space === 'work' || v.space === 'console' || v.space === 'audit' ? { space: v.space } : {}),
        ...(typeof v.collapsed === 'boolean' ? { collapsed: v.collapsed } : {}),
        ...(Array.isArray(v.shut) ? { shut: v.shut.filter((x): x is string => typeof x === 'string') } : {}),
      };
    }
  } catch {
    // Unreadable or blocked storage: the defaults apply.
  }
  cache.set(user, mem);
  return mem;
}

function writeMemory(user: string, up: NavMemory) {
  const next = { ...readMemory(user), ...up };
  cache.set(user, next);
  try {
    localStorage.setItem(storageKey(user), JSON.stringify(next));
  } catch {
    // The choice lasts until the page is reloaded.
  }
  listeners.forEach((l) => {
    l();
  });
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
}

/** Forgets the cached memory (tests clear the storage between cases). */
export function resetNavMemory() {
  cache.clear();
}

const WORK_FALLBACK: NavSpace = { id: 'work', code: 'TRV', title: 'nav.space.work', hint: 'nav.hint.work', icon: 'work', sections: [] };

export interface NavState {
  spaces: NavSpace[];
  space: NavSpace;
  collapsed: boolean;
  toggle: () => void;
  /** Opens a space on its first page. */
  open: (id: SpaceId) => void;
  /** Whether a section shows only its heading; the one of the open page never does. */
  shut: (section: NavSection) => boolean;
  /** Folds or unfolds a section. */
  fold: (section: NavSection) => void;
}

export function useNav(): NavState {
  const { session } = useSession();
  const user = session.user.id;
  const spaces = useSpaces();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const mem = useSyncExternalStore(subscribe, () => readMemory(user));
  const fromPath = spaceOfPath(pathname);
  const wanted = fromPath ?? mem.space ?? 'work';
  // The workspace, which everyone has, when the wanted space is not theirs.
  const space = spaces.find((s) => s.id === wanted) ?? spaces.find((s) => s.id === 'work') ?? WORK_FALLBACK;
  useEffect(() => {
    if (fromPath && fromPath !== readMemory(user).space) writeMemory(user, { space: fromPath });
  }, [fromPath, user]);
  const toggle = useCallback(() => {
    writeMemory(user, { collapsed: !readMemory(user).collapsed });
  }, [user]);
  const open = useCallback(
    (id: SpaceId) => {
      const target = spaces.find((s) => s.id === id);
      if (!target) return;
      writeMemory(user, { space: id });
      const first = target.sections.flatMap((s) => s.items).find((i) => !i.newTab);
      if (first) void navigate(first.to);
    },
    [spaces, user, navigate],
  );
  const current = itemOfPath(spaces, pathname)?.section.title;
  const folded = mem.shut ?? SHUT_BY_DEFAULT;
  const shut = useCallback((section: NavSection) => section.title !== undefined && section.title !== current && folded.includes(section.title), [current, folded]);
  const fold = useCallback(
    (section: NavSection) => {
      const title = section.title;
      if (title === undefined) return;
      const was = readMemory(user).shut ?? SHUT_BY_DEFAULT;
      writeMemory(user, { shut: was.includes(title) ? was.filter((x) => x !== title) : [...was, title] });
    },
    [user],
  );
  return { spaces, space, collapsed: mem.collapsed ?? false, toggle, open, shut, fold };
}
