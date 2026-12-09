package gatewayidentn

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/modules/organization"
	"github.com/SigNoz/signoz/pkg/modules/serviceaccount"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
	"github.com/SigNoz/signoz/pkg/types/serviceaccounttypes"
	"github.com/SigNoz/signoz/pkg/valuer"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

// syncer keeps the users table and OpenFGA in line with the identities
// api-gateway asserts: other tables reference users, and access checks read
// role grants from OpenFGA, not from the token.
type syncer struct {
	orgs   organization.Getter
	getter user.Getter
	setter user.Setter
	authz  authz.AuthZ
	sas    serviceaccount.Module

	// grantsOnly is set when the tuples live in api-gateway's OpenFGA, which
	// also owns the users and service accounts: role grants are synced, users
	// get a row without roles, and service accounts none.
	grantsOnly bool

	mu   sync.Mutex
	seen map[string]synced // by user or service account ID
}

// synced is the roles a subject was last synced to. It expires because
// another replica, or a role edit in the UI, can change the grants after it.
type synced struct {
	roles string
	at    time.Time
}

const syncTTL = 30 * time.Second

// sync creates the user or service account on first sight, with the token's
// ID, and makes its roles match the token's.
// shortcut: the org must already exist (migrated tenants); create it here once api-gateway's register flow lands.
func (s *syncer) sync(ctx context.Context, id *authtypes.Identity, roles []string) error {
	subject := id.UserID.StringValue()
	if id.Principal == authtypes.PrincipalServiceAccount {
		subject = id.ServiceAccountID.StringValue()
	}

	roles = slices.Clone(roles)
	slices.Sort(roles)
	key := strings.Join(roles, ",")

	s.mu.Lock()
	last, ok := s.seen[subject]
	s.mu.Unlock()

	done := ok && last.roles == key && time.Since(last.at) < syncTTL
	if done {
		return nil
	}

	// A token for an org this deployment doesn't have must not write anything.
	if _, err := s.orgs.Get(ctx, id.OrgID); err != nil {
		if errors.Ast(err, errors.TypeNotFound) {
			return errors.Wrapf(err, errors.TypeUnauthenticated, errors.CodeUnauthenticated, "gateway identity org %s is not in this deployment", id.OrgID)
		}

		return err
	}

	var err error
	switch {
	case s.grantsOnly:
		err = s.syncGrants(ctx, id, roles)
		if err == nil && id.Principal == authtypes.PrincipalUser {
			err = s.userRow(ctx, id)
		}
	case id.Principal == authtypes.PrincipalUser:
		err = s.syncUser(ctx, id, roles)
	case id.Principal == authtypes.PrincipalServiceAccount:
		err = s.syncServiceAccount(ctx, id, roles)
	default:
		return nil
	}

	if err != nil {
		return err
	}

	s.mu.Lock()
	s.seen[subject] = synced{roles: key, at: time.Now()}
	s.mu.Unlock()

	return nil
}

// syncGrants makes the subject's role grants in OpenFGA match the token's roles.
func (s *syncer) syncGrants(ctx context.Context, id *authtypes.Identity, roles []string) error {
	resource, selector := coretypes.NewResourceUser(), id.UserID
	if id.Principal == authtypes.PrincipalServiceAccount {
		resource, selector = coretypes.NewResourceServiceAccount(), id.ServiceAccountID
	}

	subject := authtypes.MustNewSubject(resource, selector.StringValue(), id.OrgID, nil)
	selectors := make([]coretypes.Selector, 0, len(roles))
	for _, name := range roles {
		selectors = append(selectors, coretypes.TypeRole.MustSelector(name))
	}

	desired := authtypes.NewTuples(coretypes.NewResourceRole(), subject, authtypes.Relation{Verb: coretypes.VerbAssignee}, selectors, id.OrgID)

	// A new user's first page load sends many requests at once, and their
	// writes of the same grants conflict in OpenFGA; the retry reads what the
	// winner wrote.
	var err error
	for range 2 {
		var existing []*openfgav1.TupleKey
		existing, err = s.authz.ReadTuples(ctx, &openfgav1.ReadRequestTupleKey{User: subject, Relation: coretypes.VerbAssignee.StringValue(), Object: coretypes.TypeRole.StringValue() + ":"})
		if err != nil {
			return err
		}

		additions, deletions := authtypes.DiffTuples(existing, desired)
		if err = s.authz.Write(ctx, additions, deletions); err == nil {
			return nil
		}
	}

	return err
}

func (s *syncer) syncUser(ctx context.Context, id *authtypes.Identity, roles []string) error {
	_, err := s.getter.GetUserByOrgIDAndID(ctx, id.OrgID, id.UserID)
	switch {
	case err == nil:
		return s.updateRoles(ctx, id, roles)
	case errors.Ast(err, errors.TypeNotFound):
		return s.create(ctx, id, roles)
	}

	return err
}

// userRow creates a user's row without roles: preferences and dashboard pins,
// which SigNoz still serves, reference it.
func (s *syncer) userRow(ctx context.Context, id *authtypes.Identity) error {
	_, err := s.getter.GetUserByOrgIDAndID(ctx, id.OrgID, id.UserID)
	if err == nil || !errors.Ast(err, errors.TypeNotFound) {
		return err
	}

	u, err := newUser(id)
	if err != nil {
		return err
	}

	err = s.setter.CreateUser(ctx, u)
	if err != nil && errors.Ast(err, errors.TypeAlreadyExists) { // another replica got there first
		_, err = s.getter.GetUserByOrgIDAndID(ctx, id.OrgID, id.UserID)
	}

	return err
}

func newUser(id *authtypes.Identity) (*types.User, error) {
	u, err := types.NewUser(strings.Split(id.Email.StringValue(), "@")[0], id.Email, id.OrgID, types.UserStatusActive)
	if err != nil {
		return nil, err
	}

	u.ID = id.UserID

	return u, nil
}

func (s *syncer) create(ctx context.Context, id *authtypes.Identity, roles []string) error {
	u, err := newUser(id)
	if err != nil {
		return err
	}

	err = s.setter.CreateUser(ctx, u, user.WithRoleNames(roles))
	if err != nil && errors.Ast(err, errors.TypeAlreadyExists) { // another replica got there first
		return s.updateRoles(ctx, id, roles)
	}

	return err
}

func (s *syncer) updateRoles(ctx context.Context, id *authtypes.Identity, roles []string) error {
	current, err := s.getter.GetRolesByUserID(ctx, id.UserID)
	if err != nil {
		return err
	}

	names := make([]string, 0, len(current))
	for _, ur := range current {
		if ur.Role != nil {
			names = append(names, ur.Role.Name)
		}
	}
	slices.Sort(names)

	if slices.Equal(names, roles) {
		return nil
	}

	subject := authtypes.MustNewSubject(coretypes.NewResourceUser(), id.UserID.StringValue(), id.OrgID, nil)
	if err := s.authz.ModifyGrant(ctx, id.OrgID, names, roles, subject); err != nil {
		return err
	}

	return s.setter.UpdateUserRoles(ctx, id.OrgID, id.UserID, roles)
}

// syncServiceAccount creates the service account on first sight and sets its
// roles through the module, which grants and revokes them in OpenFGA.
// shortcut: a SigNoz service account with the same active name and another ID blocks the create; copy service accounts with their IDs before api-gateway serves them.
func (s *syncer) syncServiceAccount(ctx context.Context, id *authtypes.Identity, roles []string) error {
	sa, err := s.sas.GetWithRoles(ctx, id.OrgID, id.ServiceAccountID)
	if err != nil && errors.Ast(err, errors.TypeNotFound) {
		created := &serviceaccounttypes.ServiceAccount{
			Identifiable: types.Identifiable{ID: id.ServiceAccountID},
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
			Name:         strings.Split(id.Email.StringValue(), "@")[0],
			Email:        id.Email,
			Status:       serviceaccounttypes.ServiceAccountStatusActive,
			OrgID:        id.OrgID,
		}
		sa, err = serviceaccounttypes.NewServiceAccountWithRoles(created, nil), s.sas.Create(ctx, id.OrgID, created)
		if err != nil && errors.Ast(err, errors.TypeAlreadyExists) { // another replica got there first
			sa, err = s.sas.GetWithRoles(ctx, id.OrgID, id.ServiceAccountID)
		}
	}

	if err != nil {
		return err
	}

	extra := map[string]valuer.UUID{}
	for _, r := range sa.ServiceAccountRoles {
		if r.Role != nil {
			extra[r.Role.Name] = r.RoleID
		}
	}

	for _, name := range roles {
		if _, ok := extra[name]; !ok {
			if _, err := s.sas.SetRoleByName(ctx, id.OrgID, id.ServiceAccountID, name); err != nil {
				return err
			}
		}

		delete(extra, name)
	}

	for _, roleID := range extra {
		if err := s.sas.DeleteRole(ctx, id.OrgID, id.ServiceAccountID, roleID); err != nil {
			return err
		}
	}

	return nil
}
