// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
)

// Sign-in rules and their reviews (ADR-0137). The rules are
// installation-wide: read with installation:users:read, changed with
// installation:users:write. Reviewers are users a rule names, so the
// list of what to review and of one's own sign-ins need no permission.

const invalidSignInRule = "A rule needs a name, an action, every user or at least one user or group (at most 100 each), " +
	"the organizations of a group named in a filter, " +
	"known clients, valid networks, an IANA time zone, schedule windows with start before end, a priority of 1 to 1000; " +
	"a review rule names 1 to 50 reviewers and waits 1 to 30 minutes, the others name none."

func (s *Server) signInCaller(ctx context.Context, perm authz.Permission) (caller, bool, error) {
	if s.SignIn == nil {
		return caller{}, false, errors.New("sign-in rules not configured")
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(perm), nil
}

// signInSelf is the caller's own sign-in, which a change of the rules may
// not refuse.
func signInSelf(ctx context.Context, user uuid.UUID) signin.Self {
	c := clientFrom(ctx)
	ip, err := netip.ParseAddr(c.Address)
	if err != nil {
		ip = netip.Addr{}
	}
	return signin.Self{User: user, Client: signin.ClientConsole, SourceIP: ip}
}

func fromAPISchedule(ws []apigen.ScheduleWindow) ([]access.Window, bool) {
	var out []access.Window
	for _, w := range ws {
		start, ok1 := access.ParseMinute(w.Start)
		end, ok2 := access.ParseMinute(w.End)
		if !ok1 || !ok2 {
			return nil, false
		}
		win := access.Window{Start: start, End: end}
		for _, d := range w.Days {
			wd, ok := access.ParseDay(string(d))
			if !ok {
				return nil, false
			}
			win.Days = append(win.Days, wd)
		}
		out = append(out, win)
	}
	return out, true
}

func toAPISchedule(ws []access.Window) []apigen.ScheduleWindow {
	out := []apigen.ScheduleWindow{}
	for _, w := range ws {
		days := make([]apigen.Weekday, 0, len(w.Days))
		for _, d := range w.Days {
			days = append(days, apigen.Weekday(access.DayName(d)))
		}
		out = append(out, apigen.ScheduleWindow{Days: days, Start: access.FormatMinute(w.Start), End: access.FormatMinute(w.End)})
	}
	return out
}

func fromAPISignInRule(b apigen.SignInRuleInput) (signin.Input, bool) {
	in := signin.Input{Name: b.Name, Description: deref(b.Description), Priority: deref(b.Priority), AllUsers: deref(b.AllUsers),
		Users: ids(b.Users), Groups: ids(b.Groups), SourceCIDRs: deref(b.SourceCidrs), TimeZone: deref(b.TimeZone),
		UserFilter: fromAPISignInFilter(b.UserFilter), SourceRanges: deref(b.SourceRanges),
		Action: string(b.Action), Reviewers: ids(b.Reviewers), ReviewMinutes: deref(b.ReviewMinutes)}
	if b.Status != nil {
		in.Status = string(*b.Status)
	}
	for _, c := range deref(b.Clients) {
		in.Clients = append(in.Clients, string(c))
	}
	var ok bool
	if in.Schedule, ok = fromAPISchedule(deref(b.Schedule)); !ok {
		return signin.Input{}, false
	}
	return in, true
}

func fromAPISignInFilter(f *apigen.SignInFilter) signin.Filter {
	out := signin.Filter{}
	for _, c := range deref(f) {
		out = append(out, signin.Condition{Condition: access.Condition{Attr: string(c.Attr), Op: string(c.Op), Values: c.Values},
			Organizations: ids(c.Organizations)})
	}
	return out
}

func toAPISignInFilter(f signin.Filter) apigen.SignInFilter {
	out := make(apigen.SignInFilter, 0, len(f))
	for _, c := range f {
		item := apigen.SignInCondition{Attr: apigen.SignInConditionAttr(c.Attr), Op: apigen.SignInConditionOp(c.Op), Values: c.Values}
		if c.Attr == access.AttrGroup {
			item.Organizations = &c.Organizations
		}
		out = append(out, item)
	}
	return out
}

// signInNames resolves the users, groups and organizations of rules for
// display.
type signInNames struct {
	orgs   map[uuid.UUID]string
	users  map[uuid.UUID]iam.User
	groups map[uuid.UUID]signin.GroupName
}

func (s *Server) signInNames(ctx context.Context, rules []signin.Rule) (signInNames, error) {
	out := signInNames{users: map[uuid.UUID]iam.User{}}
	var groups []uuid.UUID
	filtered := false
	for _, r := range rules {
		filtered = filtered || len(r.UserFilter.Organizations()) > 0
		for _, id := range append(append([]uuid.UUID{}, r.Users...), r.Reviewers...) {
			if _, ok := out.users[id]; ok {
				continue
			}
			u, err := s.IAM.GetUser(ctx, id)
			if errors.Is(err, iam.ErrNotFound) {
				continue
			} else if err != nil {
				return out, err
			}
			out.users[id] = u
		}
		groups = append(groups, r.Groups...)
	}
	var err error
	if filtered {
		if out.orgs, err = s.SignIn.OrganizationNames(ctx); err != nil {
			return out, err
		}
	}
	out.groups, err = s.SignIn.GroupNames(ctx, groups)
	return out, err
}

func (n signInNames) user(id uuid.UUID) apigen.SignInRuleUser {
	u := n.users[id]
	out := apigen.SignInRuleUser{Id: id, Username: u.Username}
	if u.DisplayName != "" {
		out.DisplayName = &u.DisplayName
	}
	return out
}

func toAPISignInRule(r signin.Rule, n signInNames) apigen.SignInRule {
	out := apigen.SignInRule{Id: r.ID, Name: r.Name, Description: r.Description, Status: apigen.OrganizationStatus(r.Status),
		Priority: r.Priority, AllUsers: r.AllUsers, Users: []apigen.SignInRuleUser{}, Groups: []apigen.SignInRuleGroup{},
		Clients: []apigen.SignInClient{}, SourceCidrs: cidrStrings(r.SourceCIDRs), TimeZone: r.TimeZone, Schedule: toAPISchedule(r.Schedule),
		Action: apigen.SignInRuleAction(r.Action), Reviewers: []apigen.SignInRuleUser{}, ReviewMinutes: r.ReviewMinutes,
		Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		UserFilter: toAPISignInFilter(r.UserFilter), FilterOrganizations: []apigen.SignInFilterOrganization{}, ToConfirm: r.UserFilter.ToConfirm(),
		SourceRanges: access.RangeStrings(r.SourceRanges)}
	for _, id := range r.UserFilter.Organizations() {
		out.FilterOrganizations = append(out.FilterOrganizations, apigen.SignInFilterOrganization{Id: id, Name: n.orgs[id]})
	}
	for _, id := range r.Users {
		out.Users = append(out.Users, n.user(id))
	}
	for _, id := range r.Reviewers {
		out.Reviewers = append(out.Reviewers, n.user(id))
	}
	for _, id := range r.Groups {
		g := n.groups[id]
		item := apigen.SignInRuleGroup{Id: id, Name: g.Name}
		if g.OrgName != "" {
			item.Organization = &g.OrgName
		}
		out.Groups = append(out.Groups, item)
	}
	for _, c := range r.Clients {
		out.Clients = append(out.Clients, apigen.SignInClient(c))
	}
	return out
}

func (s *Server) apiSignInRule(ctx context.Context, r signin.Rule) (apigen.SignInRule, error) {
	n, err := s.signInNames(ctx, []signin.Rule{r})
	if err != nil {
		return apigen.SignInRule{}, err
	}
	return toAPISignInRule(r, n), nil
}

// ListSignInRules implements GET /installation/sign-in-rules.
func (s *Server) ListSignInRules(ctx context.Context, _ apigen.ListSignInRulesRequestObject) (apigen.ListSignInRulesResponseObject, error) {
	_, ok, err := s.signInCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.ListSignInRules403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	rules, err := s.SignIn.List(ctx)
	if err != nil {
		return nil, err
	}
	n, err := s.signInNames(ctx, rules)
	if err != nil {
		return nil, err
	}
	out := apigen.SignInRuleList{Items: []apigen.SignInRule{}, Ignored: s.SignIn.Off}
	for _, r := range rules {
		out.Items = append(out.Items, toAPISignInRule(r, n))
	}
	return apigen.ListSignInRules200JSONResponse{Body: out, Headers: apigen.ListSignInRules200ResponseHeaders{CacheControl: &noStore}}, nil
}

// GetSignInRule implements GET /installation/sign-in-rules/{ruleId}.
func (s *Server) GetSignInRule(ctx context.Context, req apigen.GetSignInRuleRequestObject) (apigen.GetSignInRuleResponseObject, error) {
	_, ok, err := s.signInCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetSignInRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r, err := s.SignIn.Get(ctx, req.RuleId)
	if errors.Is(err, signin.ErrNotFound) {
		return apigen.GetSignInRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	out, err := s.apiSignInRule(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.GetSignInRule200JSONResponse(out), nil
}

const lockoutTitle = "This change would refuse your own sign-in, from this address with the web console."

// CreateSignInRule implements POST /installation/sign-in-rules.
func (s *Server) CreateSignInRule(ctx context.Context, req apigen.CreateSignInRuleRequestObject) (apigen.CreateSignInRuleResponseObject, error) {
	c, ok, err := s.signInCaller(ctx, authz.InstallUsersWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.CreateSignInRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in, valid := fromAPISignInRule(*req.Body)
	if !valid {
		return apigen.CreateSignInRule400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidSignInRule)}, nil
	}
	r, err := s.SignIn.Create(ctx, in, c.user, signInSelf(ctx, c.user.ID))
	switch {
	case errors.Is(err, signin.ErrInvalid):
		return apigen.CreateSignInRule400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidSignInRule)}, nil
	case errors.Is(err, signin.ErrConflict):
		return apigen.CreateSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CONFLICT", "A rule already has this name.")}, nil
	case errors.Is(err, signin.ErrLockout):
		return apigen.CreateSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("LOCKOUT", lockoutTitle)}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.apiSignInRule(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.CreateSignInRule201JSONResponse(out), nil
}

// UpdateSignInRule implements PUT /installation/sign-in-rules/{ruleId}.
func (s *Server) UpdateSignInRule(ctx context.Context, req apigen.UpdateSignInRuleRequestObject) (apigen.UpdateSignInRuleResponseObject, error) {
	c, ok, err := s.signInCaller(ctx, authz.InstallUsersWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.UpdateSignInRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in, valid := fromAPISignInRule(*req.Body)
	if !valid {
		return apigen.UpdateSignInRule400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidSignInRule)}, nil
	}
	r, err := s.SignIn.Update(ctx, req.RuleId, deref(req.Body.Version), in, c.user, signInSelf(ctx, c.user.ID))
	switch {
	case errors.Is(err, signin.ErrNotFound):
		return apigen.UpdateSignInRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, signin.ErrInvalid):
		return apigen.UpdateSignInRule400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidSignInRule)}, nil
	case errors.Is(err, signin.ErrConflict):
		return apigen.UpdateSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("CONFLICT", "A rule already has this name.")}, nil
	case errors.Is(err, signin.ErrStale):
		return apigen.UpdateSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("STALE", "The rule changed meanwhile: reload it.")}, nil
	case errors.Is(err, signin.ErrLockout):
		return apigen.UpdateSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("LOCKOUT", lockoutTitle)}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.apiSignInRule(ctx, r)
	if err != nil {
		return nil, err
	}
	return apigen.UpdateSignInRule200JSONResponse(out), nil
}

// DeleteSignInRule implements DELETE /installation/sign-in-rules/{ruleId}.
func (s *Server) DeleteSignInRule(ctx context.Context, req apigen.DeleteSignInRuleRequestObject) (apigen.DeleteSignInRuleResponseObject, error) {
	c, ok, err := s.signInCaller(ctx, authz.InstallUsersWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.DeleteSignInRule403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.SignIn.Delete(ctx, req.RuleId, c.user, signInSelf(ctx, c.user.ID))
	switch {
	case errors.Is(err, signin.ErrNotFound):
		return apigen.DeleteSignInRule404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, signin.ErrLockout):
		return apigen.DeleteSignInRule409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("LOCKOUT", lockoutTitle)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteSignInRule204Response{}, nil
}

// CheckSignInRules implements POST /installation/sign-in-rules/check.
func (s *Server) CheckSignInRules(ctx context.Context, req apigen.CheckSignInRulesRequestObject) (apigen.CheckSignInRulesResponseObject, error) {
	_, ok, err := s.signInCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.CheckSignInRules403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	var ip netip.Addr
	if b.SourceIp != nil && *b.SourceIp != "" {
		if ip, err = netip.ParseAddr(*b.SourceIp); err != nil {
			return apigen.CheckSignInRules400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid address.")}, nil
		}
	}
	at := time.Now()
	if b.At != nil {
		at = *b.At
	}
	d, err := s.SignIn.Check(ctx, b.UserId, string(b.Client), ip, at)
	if err != nil {
		return nil, err
	}
	out := apigen.SignInRuleDecision{Action: apigen.SignInRuleAction(d.Action)}
	if d.Rule != nil {
		out.RuleId, out.RuleName = &d.Rule.ID, &d.Rule.Name
	}
	return apigen.CheckSignInRules200JSONResponse(out), nil
}

func toAPISignInReview(r signin.Review) apigen.SignInReview {
	out := apigen.SignInReview{Id: r.ID, UserId: r.User, Username: r.Username, RuleId: r.RuleID, RuleName: r.RuleName,
		Reviewers: r.Reviewers, Client: apigen.SignInClient(r.Client), ClientAddress: r.ClientAddress, Method: r.Method,
		Status: apigen.SignInReviewStatus(r.Status), CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedAt: r.DecidedAt,
		DecidedBy: r.DecidedBy, Comment: r.Comment, MayDecide: r.MayDecide}
	if out.Reviewers == nil {
		out.Reviewers = []uuid.UUID{}
	}
	if r.DisplayName != "" {
		out.DisplayName = &r.DisplayName
	}
	if r.UserAgent != "" {
		out.UserAgent = &r.UserAgent
	}
	if r.DecidedName != "" {
		out.DecidedByUsername = &r.DecidedName
	}
	return out
}

// GetMySignInReview implements GET /auth/sign-in-review.
func (s *Server) GetMySignInReview(ctx context.Context, _ apigen.GetMySignInReviewRequestObject) (apigen.GetMySignInReviewResponseObject, error) {
	p, ok := PrincipalFrom(ctx)
	nf := apigen.GetMySignInReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !ok || p.Session.SignInReview == nil || s.SignIn == nil {
		return nf, nil
	}
	r, err := s.SignIn.GetReview(ctx, *p.Session.SignInReview, uuid.Nil)
	if errors.Is(err, signin.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	// The user signing in is told who decided, not who else could.
	r.Reviewers = []uuid.UUID{}
	return apigen.GetMySignInReview200JSONResponse{Body: toAPISignInReview(r), Headers: apigen.GetMySignInReview200ResponseHeaders{CacheControl: &noStore}}, nil
}

// ListSignInReviews implements GET /sign-in-reviews.
func (s *Server) ListSignInReviews(ctx context.Context, req apigen.ListSignInReviewsRequestObject) (apigen.ListSignInReviewsResponseObject, error) {
	c, allowed, err := s.signInCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return nil, err
	}
	view := signin.ViewToReview
	if req.Params.View != nil {
		view = string(*req.Params.View)
	}
	status := ""
	if req.Params.Status != nil {
		status = string(*req.Params.Status)
	}
	if (view != signin.ViewToReview && view != signin.ViewMine && view != signin.ViewNotices && view != signin.ViewAll) || !signin.ValidReviewStatus(status) {
		return apigen.ListSignInReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown view or status.")}, nil
	}
	if view == signin.ViewAll && !allowed {
		return apigen.ListSignInReviews403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListSignInReviews400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	reviews, next, err := s.SignIn.ListReviews(ctx, c.user.ID, view, status, p.Limit, p.After)
	if err != nil {
		return nil, err
	}
	out := apigen.SignInReviewPage{Items: []apigen.SignInReview{}}
	for _, r := range reviews {
		out.Items = append(out.Items, toAPISignInReview(r))
	}
	if next != uuid.Nil {
		cursor := iam.EncodeCursor(next)
		out.NextCursor = &cursor
	}
	return apigen.ListSignInReviews200JSONResponse{Body: out, Headers: apigen.ListSignInReviews200ResponseHeaders{CacheControl: &noStore}}, nil
}

// decideSignIn approves or denies a review; the outcome says how it ended.
func (s *Server) decideSignIn(ctx context.Context, id uuid.UUID, approve bool, comment string) (signin.Review, decideOutcome, error) {
	c, _, err := s.signInCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return signin.Review{}, 0, err
	}
	r, err := s.SignIn.GetReview(ctx, id, c.user.ID)
	if errors.Is(err, signin.ErrNotFound) {
		return signin.Review{}, decideNotFound, nil
	} else if err != nil {
		return signin.Review{}, 0, err
	}
	// Only the user and the reviewers learn that the review exists.
	if r.User != c.user.ID && !containsID(r.Reviewers, c.user.ID) {
		return signin.Review{}, decideNotFound, nil
	}
	out, err := s.SignIn.DecideReview(ctx, id, c.user, approve, comment)
	switch {
	case errors.Is(err, signin.ErrInvalid):
		return signin.Review{}, decideBad, nil
	case errors.Is(err, signin.ErrNotReviewer):
		return signin.Review{}, decideForbidden, nil
	case errors.Is(err, signin.ErrDecided):
		return signin.Review{}, decideConflict, nil
	case errors.Is(err, signin.ErrNotFound):
		return signin.Review{}, decideNotFound, nil
	case err != nil:
		return signin.Review{}, 0, err
	}
	out.MayDecide = false
	return out, decided, nil
}

func containsID(ids []uuid.UUID, id uuid.UUID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

const signInDecided = "This sign-in was already decided, or its time ran out."

// ApproveSignInReview implements POST /sign-in-reviews/{reviewId}/approve.
func (s *Server) ApproveSignInReview(ctx context.Context, req apigen.ApproveSignInReviewRequestObject) (apigen.ApproveSignInReviewResponseObject, error) {
	comment := ""
	if req.Body != nil {
		comment = deref(req.Body.Comment)
	}
	r, outcome, err := s.decideSignIn(ctx, req.ReviewId, true, comment)
	switch {
	case err != nil:
		return nil, err
	case outcome == decideBad:
		return apigen.ApproveSignInReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A comment of at most 1000 characters.")}, nil
	case outcome == decideForbidden:
		return apigen.ApproveSignInReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case outcome == decideNotFound:
		return apigen.ApproveSignInReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case outcome == decideConflict:
		return apigen.ApproveSignInReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", signInDecided)}, nil
	}
	return apigen.ApproveSignInReview200JSONResponse(toAPISignInReview(r)), nil
}

// DenySignInReview implements POST /sign-in-reviews/{reviewId}/deny.
func (s *Server) DenySignInReview(ctx context.Context, req apigen.DenySignInReviewRequestObject) (apigen.DenySignInReviewResponseObject, error) {
	r, outcome, err := s.decideSignIn(ctx, req.ReviewId, false, deref(req.Body.Comment))
	switch {
	case err != nil:
		return nil, err
	case outcome == decideBad:
		return apigen.DenySignInReview400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A denial needs a comment of at most 1000 characters, shown to the user.")}, nil
	case outcome == decideForbidden:
		return apigen.DenySignInReview403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	case outcome == decideNotFound:
		return apigen.DenySignInReview404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case outcome == decideConflict:
		return apigen.DenySignInReview409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("REVIEW_DECIDED", signInDecided)}, nil
	}
	return apigen.DenySignInReview200JSONResponse(toAPISignInReview(r)), nil
}
