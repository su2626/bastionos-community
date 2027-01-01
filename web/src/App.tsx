// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState } from 'react';
import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router';
import { AdminIndex, ConsoleLayout, NotFound, RequireAdmin } from './components/Shell';
import { ErrorLine, Loading } from './components/ui';
import { BrandingEffect } from './components/Brand';
import { SessionProvider } from './components/SessionProvider';
import { currentMode } from './lib/brand';
import { THEME_OF_MODE } from './lib/themes';
import { LangContext, resolveLang, useLoadedLang, type Lang } from './lib/i18n';
import { useSessionQuery } from './lib/session';
import { AccessRequestsPage } from './pages/AccessRequests';
import { CommandReviewsPage } from './pages/CommandReviews';
import { SignInReviewsPage } from './pages/SignInReviews';
import { ApprovalsPage } from './pages/Approvals';
import { ConfirmationPanel } from './pages/ConnectionReviews';
import { SignInRulesPage } from './pages/SignInRules';
import { AccountsPage } from './pages/Accounts';
import { ApprovalWorkflowsPage } from './pages/ApprovalWorkflows';
import { NotificationsPage } from './pages/Notifications';
import { RotationSchedulesPage } from './pages/RotationSchedules';
import { DiscoveryPage } from './pages/Discovery';
import { AccessReviewPage, AccessReviewsPage, ComplianceCampaignPage, CompliancePage } from './pages/Compliance';
import { ConnectorsPage } from './pages/Connectors';
import { RelaysPage } from './pages/Relays';
import { ZonesPage } from './pages/Zones';
import { AdhocPage } from './pages/Adhoc';
import { DirectoriesPage } from './pages/Directories';
import { IdentityProvidersPage } from './pages/IdentityProviders';
import { AssetDetailPage } from './pages/AssetDetail';
import { DeletionRequestsPage } from './pages/DeletionRequests';
import { AssetsPage } from './pages/Assets';
import { AuditPage } from './pages/Audit';
import { AuditOverviewPage } from './pages/AuditOverview';
import { LicensePage } from './pages/License';
import { BrandingPage } from './pages/Branding';
import { OperationsPage } from './pages/Operations';
import { SecurityPage } from './pages/Security';
import { AuditExportPage } from './pages/AuditExport';
import { HighAvailabilityPage } from './pages/HighAvailability';
import { SmsAlertsPage } from './pages/SmsAlerts';
import { TasksPage } from './pages/Tasks';
import { ConnectionsPage } from './pages/Connections';
import { LivePage } from './pages/Live';
import { SharesPage } from './pages/Shares';
import { RecordingsPage } from './pages/Recordings';
import { TransfersPage } from './pages/Transfers';
import { CommandHistoryPage } from './pages/CommandHistory';
import { RecordingSearchPage } from './pages/RecordingSearch';
import { CommandsPage } from './pages/Commands';
import { TerminalPage } from './pages/Terminal';
import { ConnectPage } from './pages/Connect';
import { DashboardPage } from './pages/Dashboard';
import { DatabasesPage } from './pages/Databases';
import { DesktopsPage, DesktopViewPage } from './pages/Desktops';
import { WorkbenchPage } from './pages/Workbench';
import { HomePage } from './pages/Home';
import { LoginPage } from './pages/Login';
import { GuestPage } from './pages/Guest';
import { GroupsPage, UsersPage } from './pages/Identities';
import { CommandPoliciesPage } from './pages/CommandPolicies';
import { MaskingPoliciesPage } from './pages/MaskingPolicies';
import { ClipboardPoliciesPage } from './pages/ClipboardPolicies';
import { OrganizationsPage } from './pages/Organizations';
import { RolesPage } from './pages/Roles';
import { SupervisionPage } from './pages/Supervision';
import { PanicPage } from './pages/Panic';
import { PoliciesPage } from './pages/Policies';
import { PolicyEditPage } from './pages/PolicyEdit';
import { SettingsPage } from './pages/Settings';

const LANG_KEY = 'bastionos.lang';

function storedLang(): string | undefined {
  try {
    return localStorage.getItem(LANG_KEY) ?? undefined;
  } catch {
    return undefined;
  }
}

/** Signed-in routes: unauthenticated visitors, and sessions still missing their second factor, go to the sign-in page. */
function RequireSession() {
  const session = useSessionQuery();
  const location = useLocation();
  if (session.isPending) return <Loading />;
  if (session.isError) return <ErrorLine error={session.error} />;
  // A session whose second factor is pending finishes signing in first.
  if (!session.data || session.data.mfa_state !== 'complete') {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  return (
    <SessionProvider session={session.data}>
      <Outlet />
      <ConfirmationPanel />
    </SessionProvider>
  );
}

export function App() {
  const session = useSessionQuery();
  const [chosen, setChosen] = useState(storedLang);
  const pref = session.data?.preferences.locale;
  // Signed in, the stored preference decides ('auto' follows the browser);
  // the sign-in page's own choice applies only before sign-in.
  const wanted: Lang = resolveLang(pref ?? chosen);
  const lang = useLoadedLang(wanted);
  const choose = (l: Lang) => {
    try {
      localStorage.setItem(LANG_KEY, l);
    } catch {
      // Without storage the choice lasts for this page only.
    }
    setChosen(l);
  };
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  return (
    <LangContext value={lang}>
      <BrandingEffect theme={session.data?.preferences.ui_theme ?? THEME_OF_MODE[currentMode()]} />
      <Routes>
        <Route path="/login" element={<LoginPage lang={wanted} onLang={choose} />} />
        <Route path="/guest" element={<GuestPage />} />
        <Route element={<RequireSession />}>
          <Route element={<ConsoleLayout />}>
            <Route index element={<HomePage />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="connect/:target?" element={<ConnectPage />} />
            <Route path="terminal" element={<TerminalPage />} />
            <Route path="databases" element={<DatabasesPage />} />
            <Route path="desktops" element={<DesktopsPage />} />
            <Route path="desktops/open" element={<DesktopViewPage />} />
            <Route path="sql" element={<WorkbenchPage />} />
            <Route path="adhoc" element={<AdhocPage />} />
            <Route path="shares" element={<SharesPage />} />
            <Route path="approvals" element={<ApprovalsPage />} />
            <Route path="requests" element={<AccessRequestsPage />} />
            <Route path="command-reviews" element={<CommandReviewsPage />} />
            <Route path="deletion-requests" element={<DeletionRequestsPage />} />
            <Route path="sign-in-reviews" element={<SignInReviewsPage />} />
            <Route path="access-reviews" element={<AccessReviewsPage />} />
            <Route path="access-reviews/:campaignId" element={<AccessReviewPage />} />
            {/* Outside /admin: a key holder may hold no administrative right. */}
            <Route path="panic" element={<PanicPage />} />
            <Route path="admin" element={<RequireAdmin />}>
              <Route index element={<AdminIndex dashboard={<DashboardPage />} />} />
              <Route path="assets" element={<AssetsPage />} />
              <Route path="assets/:assetId" element={<AssetDetailPage />} />
              <Route path="accounts" element={<AccountsPage />} />
              <Route path="zones" element={<ZonesPage />} />
              <Route path="connectors" element={<ConnectorsPage />} />
              <Route path="relays" element={<RelaysPage />} />
              <Route path="users" element={<UsersPage />} />
              <Route path="groups" element={<GroupsPage />} />
              <Route path="roles" element={<RolesPage />} />
              <Route path="supervision" element={<SupervisionPage />} />
              <Route path="directories" element={<DirectoriesPage />} />
              <Route path="identity-providers" element={<IdentityProvidersPage />} />
              <Route path="sign-in-rules" element={<SignInRulesPage />} />
              <Route path="policies" element={<PoliciesPage />} />
              <Route path="policies/new" element={<PolicyEditPage />} />
              <Route path="policies/:policyId" element={<PolicyEditPage />} />
              <Route path="command-policies" element={<CommandPoliciesPage />} />
              <Route path="masking-policies" element={<MaskingPoliciesPage />} />
              <Route path="clipboard-policies" element={<ClipboardPoliciesPage />} />
              <Route path="approval-workflows" element={<ApprovalWorkflowsPage />} />
              <Route path="notifications" element={<NotificationsPage />} />
              <Route path="rotation-schedules" element={<RotationSchedulesPage />} />
              <Route path="discovery" element={<DiscoveryPage />} />
              <Route path="compliance" element={<CompliancePage />} />
              <Route path="compliance/campaigns/:campaignId" element={<ComplianceCampaignPage />} />
              <Route path="sessions" element={<ConnectionsPage />} />
              <Route path="sessions/:connectionId/recordings" element={<RecordingsPage />} />
              <Route path="sessions/:connectionId/live" element={<LivePage />} />
              <Route path="sessions/:connectionId/transfers" element={<TransfersPage />} />
              <Route path="sessions/:connectionId/commands" element={<CommandsPage />} />
              <Route path="commands" element={<CommandHistoryPage />} />
              <Route path="recording-search" element={<RecordingSearchPage />} />
              <Route path="audit" element={<AuditPage />} />
              <Route path="audit-overview" element={<AuditOverviewPage />} />
              <Route path="audit/logins" element={<AuditPage key="auth" kind="auth" />} />
              <Route path="audit/changes" element={<AuditPage key="admin" kind="admin" />} />
              <Route path="audit/access" element={<AuditPage key="access" kind="access" />} />
              <Route path="audit/transfers" element={<AuditPage key="transfer" kind="transfer" />} />
              <Route path="audit-export" element={<AuditExportPage />} />
              <Route path="license" element={<LicensePage />} />
              <Route path="branding" element={<BrandingPage />} />
              <Route path="tasks" element={<TasksPage />} />
              <Route path="operations" element={<OperationsPage />} />
              <Route path="high-availability" element={<HighAvailabilityPage />} />
              <Route path="sms-alerts" element={<SmsAlertsPage />} />
              <Route path="security" element={<SecurityPage />} />
              <Route path="organizations" element={<OrganizationsPage />} />
            </Route>
            <Route path="*" element={<NotFound />} />
          </Route>
        </Route>
      </Routes>
    </LangContext>
  );
}
