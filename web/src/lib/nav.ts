// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useCallback, useEffect, useSyncExternalStore } from 'react';
import { useLocation, useNavigate } from 'react-router';
import type { IconId } from '../components/icons';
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
 * The navigation of the console (ADR-0015): three spaces, each with a short
 * menu. Pages of the same subject share one entry of the menu and become
 * tabs in the page. What is listed, and for whom, is decided here once; the
 * top bar, the menu, the tabs and the palette read it.
 */

export type SpaceId = 'work' | 'console' | 'audit';

export interface NavItem {
  /** Short name, for the tab of a grouped page. */
  label: Key;
  /** Name in the menu and in the palette. */
  title: Key;
  icon: IconId;
  to: string;
  end?: boolean;
  /** Opens in a new browser tab (the terminal space). */
  newTab?: boolean;
  /** Things waiting behind the link, shown beside it. */
  count?: string;
  /** Pages grouped under this entry, shown as tabs in the page; the first is `to`. */
  tabs?: NavItem[];
  /** Pages reached from this one, without a tab nor an entry of their own. */
  also?: NavItem[];
}

export interface NavSection {
  title?: Key;
  items: NavItem[];
}

export interface NavSpace {
  id: SpaceId;
  title: Key;
  icon: IconId;
  sections: NavSection[];
}

/** The settings, in the menu of the user. */
export const SETTINGS: NavItem = { label: 'rail.settings', title: 'cls.settings', icon: 'settings', to: '/settings' };

/** An entry for several pages: none without a page to open, the page itself when there is only one. */
function group(entry: Omit<NavItem, 'to' | 'tabs'>, tabs: (NavItem | false)[]): NavItem | false {
  const open = tabs.filter((i): i is NavItem => i !== false);
  const first = open[0];
  if (!first) return false;
  if (open.length === 1) return { ...first, ...(entry.count ? { count: entry.count } : {}) };
  return { ...entry, to: first.to, tabs: open };
}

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
  const waitingCount = waiting.n > 0 ? { count: `${String(waiting.n)}${waiting.more ? '+' : ''}` } : {};
  const spaces: NavSpace[] = [
    {
      id: 'work',
      title: 'nav.work',
      icon: 'work',
      sections: [
        {
          items: pick([
            {
              label: 'rail.home',
              title: 'cls.home',
              icon: 'home',
              to: '/',
              end: true,
              also: [
                { label: 'rail.databases', title: 'cls.databases', icon: 'databases', to: '/databases' },
                { label: 'rail.desktops', title: 'cls.desktops', icon: 'desktops', to: '/desktops' },
              ],
            },
            { label: 'rail.terminal', title: 'cls.terminal', icon: 'term', to: '/terminal', newTab: true },
            group({ label: 'cls.approvals', title: 'cls.approvals', icon: 'reviews', ...waitingCount }, [
              { label: 'nav.all', title: 'cls.approvals', icon: 'reviews', to: '/approvals' },
              workflow && { label: 'rail.requests', title: 'cls.requests', icon: 'requests', to: '/requests' },
              { label: 'rail.commands', title: 'cls.reviews', icon: 'commands', to: '/command-reviews' },
              { label: 'rail.signInReviews', title: 'srev.title', icon: 'providers', to: '/sign-in-reviews' },
              { label: 'dreq.rail', title: 'dreq.title', icon: 'assets', to: '/deletion-requests' },
              recert && { label: 'rail.accessReviews', title: 'cls.accessReviews', icon: 'recert', to: '/access-reviews' },
            ]),
            { label: 'rail.adhoc', title: 'cls.adhoc', icon: 'adhoc', to: '/adhoc' },
            { label: 'rail.shares', title: 'cls.shares', icon: 'shares', to: '/shares' },
          ]),
        },
      ],
    },
  ];
  if (admin) {
    spaces.push({
      id: 'console',
      title: 'nav.space.console',
      icon: 'console',
      sections: [
        { items: pick([inventory && { label: 'rail.dash', title: 'cls.dash', icon: 'dash', to: '/admin', end: true }]) },
        {
          title: 'cls.resources',
          items: pick([
            inventory && { label: 'rail.assets', title: 'cls.assets', icon: 'assets', to: '/admin/assets' },
            group({ label: 'cls.accounts', title: 'cls.accounts', icon: 'accounts' }, [
              accounts && { label: 'rail.accounts', title: 'cls.accounts', icon: 'accounts', to: '/admin/accounts' },
              rotations && { label: 'rail.rotations', title: 'cls.rotations', icon: 'rotations', to: '/admin/rotation-schedules' },
            ]),
            group({ label: 'nav.network', title: 'nav.network', icon: 'relays' }, [
              inventory && { label: 'rail.zones', title: 'cls.zones', icon: 'zones', to: '/admin/zones' },
              inventory && { label: 'cls.connectors', title: 'cls.connectors', icon: 'connectors', to: '/admin/connectors' },
              inventory && { label: 'cls.relays', title: 'cls.relays', icon: 'relays', to: '/admin/relays' },
            ]),
            discovery && { label: 'rail.discovery', title: 'cls.discovery', icon: 'discovery', to: '/admin/discovery' },
          ]),
        },
        {
          title: 'nav.people',
          items: pick([
            group({ label: 'cls.users', title: 'cls.users', icon: 'users' }, [
              users && { label: 'rail.users', title: 'cls.users', icon: 'users', to: '/admin/users' },
              groups && { label: 'rail.groups', title: 'cls.groups', icon: 'groups', to: '/admin/groups' },
              roles && { label: 'rail.roles', title: 'cls.roles', icon: 'roles', to: '/admin/roles' },
              roles && { label: 'rail.supervision', title: 'cls.supervision', icon: 'supervision', to: '/admin/supervision' },
            ]),
            group({ label: 'nav.signin', title: 'nav.signin', icon: 'providers' }, [
              directories && { label: 'rail.directories', title: 'cls.directories', icon: 'directories', to: '/admin/directories' },
              providers && { label: 'cls.providers', title: 'cls.providers', icon: 'providers', to: '/admin/identity-providers' },
              signIn && { label: 'sir.title', title: 'sir.title', icon: 'rules', to: '/admin/sign-in-rules' },
            ]),
          ]),
        },
        {
          title: 'nav.access',
          items: pick([
            group({ label: 'nav.rules', title: 'nav.rules', icon: 'rules' }, [
              policies && { label: 'rail.auditAccess', title: 'cls.rules', icon: 'rules', to: '/admin/policies' },
              policies && { label: 'rail.commandRules', title: 'cls.commandRules', icon: 'commands', to: '/admin/command-policies' },
              policies && { label: 'rail.maskingRules', title: 'cls.maskingRules', icon: 'masking', to: '/admin/masking-policies' },
              policies && { label: 'rail.clipboardRules', title: 'cls.clipboardRules', icon: 'clipboard', to: '/admin/clipboard-policies' },
            ]),
            workflows && { label: 'rail.workflows', title: 'cls.workflows', icon: 'workflows', to: '/admin/approval-workflows' },
            compliance && { label: 'rail.compliance', title: 'cls.compliance', icon: 'compliance', to: '/admin/compliance' },
          ]),
        },
        {
          title: 'nav.sec.install',
          items: pick([
            group({ label: 'cls.system', title: 'cls.system', icon: 'settings' }, [
              organizations && { label: 'rail.orgs', title: 'org.title', icon: 'orgs', to: '/admin/organizations' },
              license && { label: 'rail.license', title: 'cls.license', icon: 'license', to: '/admin/license' },
              branding && { label: 'rail.branding', title: 'cls.branding', icon: 'branding', to: '/admin/branding' },
              notifications && { label: 'rail.notifications', title: 'cls.notifications', icon: 'alerts', to: '/admin/notifications' },
              smsAlerts && { label: 'cls.smsAlerts', title: 'cls.smsAlerts', icon: 'alerts', to: '/admin/sms-alerts' },
              tasks && { label: 'rail.tasks', title: 'cls.tasks', icon: 'history', to: '/admin/tasks' },
              operations && { label: 'rail.operations', title: 'cls.operations', icon: 'operations', to: '/admin/operations' },
              ha && { label: 'cls.ha', title: 'cls.ha', icon: 'operations', to: '/admin/high-availability' },
            ]),
            panic && { label: 'rail.panic', title: 'cls.panic', icon: 'panic', to: '/panic' },
          ]),
        },
      ],
    });
    // The audit space (EP-AUD-02): the overview, what happened in the
    // sessions, the journal by kind, the detections, the exports.
    const audits = pick([
            audit && { label: 'rail.auditOverview', title: 'nav.sec.overview', icon: 'dash', to: '/admin/audit-overview' },
            group({ label: 'cls.sessions', title: 'cls.sessions', icon: 'sessions' }, [
              sessions && { label: 'cls.sessions', title: 'cls.sessions', icon: 'sessions', to: '/admin/sessions' },
              sessions && { label: 'rail.commands', title: 'cls.commands', icon: 'commands', to: '/admin/commands' },
              audit && { label: 'rail.auditTransfers', title: 'cls.auditTransfers', icon: 'shares', to: '/admin/audit/transfers' },
              recordings && { label: 'rail.recordingSearch', title: 'cls.recordingSearch', icon: 'inspect', to: '/admin/recording-search' },
            ]),
            group({ label: 'nav.sec.journal', title: 'nav.sec.journal', icon: 'audit' }, [
              audit && { label: 'nav.all', title: 'cls.auditLog', icon: 'audit', to: '/admin/audit', end: true },
              audit && { label: 'rail.auditLogins', title: 'cls.auditLogins', icon: 'users', to: '/admin/audit/logins' },
              audit && { label: 'rail.auditChanges', title: 'cls.auditChanges', icon: 'history', to: '/admin/audit/changes' },
              audit && { label: 'rail.auditAccess', title: 'cls.auditAccess', icon: 'rules', to: '/admin/audit/access' },
            ]),
            security && { label: 'rail.security', title: 'cls.security', icon: 'security', to: '/admin/security' },
            auditExport && { label: 'rail.auditExport', title: 'cls.auditExport', icon: 'imp', to: '/admin/audit-export' },
    ]);
    if (audits.length > 0) spaces.push({ id: 'audit', title: 'nav.space.audit', icon: 'inspect', sections: [{ items: audits }] });
  }
  return spaces.map((s) => ({ ...s, sections: s.sections.filter((x) => x.items.length > 0) })).filter((s) => s.sections.length > 0);
}

/** The space a path belongs to; none for pages shared by all (settings). */
export function spaceOfPath(pathname: string): SpaceId | undefined {
  if (pathname === '/admin/audit' || pathname.startsWith('/admin/audit/') || pathname === '/admin/audit-overview' || pathname === '/admin/audit-export' || pathname === '/admin/security' || pathname === '/admin/commands' || pathname === '/admin/recording-search' || pathname.startsWith('/admin/sessions')) return 'audit';
  if (pathname === '/admin' || pathname.startsWith('/admin/') || pathname === '/panic') return 'console';
  if (pathname === '/' || /^\/(terminal|connect|sql|databases|desktops|adhoc|shares|requests|command-reviews|deletion-requests|sign-in-reviews|access-reviews|approvals)(\/|$)/.test(pathname)) return 'work';
  return undefined;
}

export interface NavPlace {
  space: NavSpace;
  section: NavSection;
  item: NavItem;
  /** The page itself: a tab of the item, or the item. */
  page: NavItem;
  /** On the page, not on a detail under it. */
  exact: boolean;
}

/** Every page of an entry: its tabs, or itself, then the ones reached from it. */
export function pagesOf(item: NavItem): NavItem[] {
  return [...(item.tabs ?? [item]), ...(item.also ?? [])];
}

/** What a path shows, the longest match winning (an asset's page is under Assets). */
export function placeOfPath(spaces: NavSpace[], pathname: string): NavPlace | undefined {
  let best: NavPlace | undefined;
  for (const space of spaces)
    for (const section of space.sections)
      for (const item of section.items)
        for (const page of pagesOf(item)) {
          const exact = pathname === page.to;
          const under = !page.end && page.to !== '/' && pathname.startsWith(`${page.to}/`);
          if ((exact || under) && (!best || page.to.length > best.page.to.length)) best = { space, section, item, page, exact };
        }
  // The connect page and the workbench are reached from "my access".
  if (!best && /^\/(connect|sql)(\/|$)/.test(pathname)) {
    const space = spaces.find((x) => x.id === 'work');
    const section = space?.sections[0];
    const item = section?.items.find((i) => i.to === '/');
    if (space && section && item) best = { space, section, item, page: item, exact: false };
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
  /** Titles of the sections folded to their heading. */
  shut?: string[];
}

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

const NONE_SHUT: string[] = [];
const WORK_FALLBACK: NavSpace = { id: 'work', title: 'nav.work', icon: 'work', sections: [] };

/** Small windows start with the menu folded to its icons. */
const NARROW = '(max-width: 900px)';

function watchNarrow(l: () => void) {
  if (typeof window.matchMedia !== 'function') return () => undefined;
  const mq = window.matchMedia(NARROW);
  mq.addEventListener('change', l);
  return () => {
    mq.removeEventListener('change', l);
  };
}

function isNarrow(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia(NARROW).matches;
}

export interface NavState {
  spaces: NavSpace[];
  space: NavSpace;
  /** Where the open page sits in the menu. */
  place: NavPlace | undefined;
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
    writeMemory(user, { collapsed: !(readMemory(user).collapsed ?? isNarrow()) });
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
  const place = placeOfPath(spaces, pathname);
  const current = place?.section.title;
  const narrow = useSyncExternalStore(watchNarrow, isNarrow);
  const folded = mem.shut ?? NONE_SHUT;
  const shut = useCallback((section: NavSection) => section.title !== undefined && section.title !== current && folded.includes(section.title), [current, folded]);
  const fold = useCallback(
    (section: NavSection) => {
      const title = section.title;
      if (title === undefined) return;
      const was = readMemory(user).shut ?? NONE_SHUT;
      writeMemory(user, { shut: was.includes(title) ? was.filter((x) => x !== title) : [...was, title] });
    },
    [user],
  );
  return { spaces, space, place, collapsed: mem.collapsed ?? narrow, toggle, open, shut, fold };
}
