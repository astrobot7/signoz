package gatewayidentn

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
)

// syncer keeps the users table and OpenFGA in line with the identities
// api-gateway asserts: other tables reference users, and access checks read
// role grants from OpenFGA, not from the token.
type syncer struct {
	getter user.Getter
	setter user.Setter
	authz  authz.AuthZ

	mu   sync.Mutex
	seen map[string]string // user ID to the roles last synced
}

// sync creates the user on first sight, with the token's ID, and makes its
// roles match the token's.
// shortcut: service accounts are not synced yet; add them when api-gateway serves service accounts.
// shortcut: the org must already exist (migrated tenants); create it here once api-gateway's register flow lands.
func (s *syncer) sync(ctx context.Context, id *authtypes.Identity, roles []string) error {
	if id.Principal != authtypes.PrincipalUser {
		return nil
	}

	roles = slices.Clone(roles)
	slices.Sort(roles)
	key := strings.Join(roles, ",")

	s.mu.Lock()
	done := s.seen[id.UserID.StringValue()] == key
	s.mu.Unlock()
	if done {
		return nil
	}

	_, err := s.getter.GetUserByOrgIDAndID(ctx, id.OrgID, id.UserID)
	switch {
	case err == nil:
		err = s.updateRoles(ctx, id, roles)
	case errors.Ast(err, errors.TypeNotFound):
		err = s.create(ctx, id, roles)
	}

	if err != nil {
		return err
	}

	s.mu.Lock()
	s.seen[id.UserID.StringValue()] = key
	s.mu.Unlock()

	return nil
}

func (s *syncer) create(ctx context.Context, id *authtypes.Identity, roles []string) error {
	u, err := types.NewUser(strings.Split(id.Email.StringValue(), "@")[0], id.Email, id.OrgID, types.UserStatusActive)
	if err != nil {
		return err
	}

	u.ID = id.UserID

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
