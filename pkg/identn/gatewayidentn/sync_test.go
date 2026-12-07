package gatewayidentn

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/valuer"
)

// fakeUsers is the users table and user_role rows; unused methods panic.
type fakeUsers struct {
	user.Getter
	user.Setter
	roles   map[valuer.UUID][]string // users that exist, with their roles
	created []*types.User
}

func (f *fakeUsers) GetUserByOrgIDAndID(_ context.Context, _, id valuer.UUID) (*types.User, error) {
	if _, ok := f.roles[id]; !ok {
		return nil, errors.New(errors.TypeNotFound, errors.CodeNotFound, "user not found")
	}

	return &types.User{}, nil
}

func (f *fakeUsers) GetRolesByUserID(_ context.Context, id valuer.UUID) ([]*authtypes.UserRole, error) {
	var urs []*authtypes.UserRole
	for _, name := range f.roles[id] {
		urs = append(urs, &authtypes.UserRole{Role: &authtypes.Role{Name: name}})
	}

	return urs, nil
}

func (f *fakeUsers) CreateUser(_ context.Context, u *types.User, opts ...user.CreateUserOption) error {
	f.created = append(f.created, u)
	f.roles[u.ID] = user.NewCreateUserOptions(opts...).RoleNames

	return nil
}

func (f *fakeUsers) UpdateUserRoles(_ context.Context, _, id valuer.UUID, roles []string) error {
	f.roles[id] = roles

	return nil
}

type fakeAuthZ struct {
	authz.AuthZ
	grants [][2][]string // from, to
}

func (f *fakeAuthZ) ModifyGrant(_ context.Context, _ valuer.UUID, from, to []string, _ string) error {
	f.grants = append(f.grants, [2][]string{from, to})

	return nil
}

func TestSync(t *testing.T) {
	users := &fakeUsers{roles: map[valuer.UUID][]string{}}
	az := &fakeAuthZ{}
	s := &syncer{getter: users, setter: users, authz: az, seen: map[string]string{}}
	sub, org := valuer.GenerateUUID(), valuer.GenerateUUID()
	id := authtypes.NewPrincipalUserIdentity(sub, org, valuer.MustNewEmail("ada@acme.io"), authtypes.IdentNProviderGateway)

	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-viewer"}))
	require.Len(t, users.created, 1, "first sight creates the user")
	assert.Equal(t, sub, users.created[0].ID, "with the token's ID")
	assert.Equal(t, []string{"signoz-viewer"}, users.roles[sub])

	users.roles[sub] = []string{"tampered"}
	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"tampered"}, users.roles[sub], "unchanged token roles are cached, no lookup")

	s.seen = map[string]string{}
	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-editor"}))
	assert.Equal(t, [][2][]string{{{"tampered"}, {"signoz-editor"}}}, az.grants, "changed roles are regranted")
	assert.Equal(t, []string{"signoz-editor"}, users.roles[sub])
	assert.Len(t, users.created, 1)

	sa := authtypes.NewPrincipalServiceAccountIdentity(valuer.GenerateUUID(), org, valuer.Email{}, authtypes.IdentNProviderGateway)
	require.NoError(t, s.sync(t.Context(), sa, []string{"signoz-admin"}))
	assert.Len(t, users.created, 1, "service accounts are not synced yet")
}
