package gatewayidentn

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/modules/organization"
	"github.com/SigNoz/signoz/pkg/modules/serviceaccount"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/serviceaccounttypes"
	"github.com/SigNoz/signoz/pkg/valuer"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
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

// fakeOrgs knows one org, the deployment's; unused methods panic.
type fakeOrgs struct {
	organization.Getter
	id valuer.UUID
}

func (f fakeOrgs) Get(_ context.Context, id valuer.UUID) (*types.Organization, error) {
	if id != f.id {
		return nil, errors.New(errors.TypeNotFound, errors.CodeNotFound, "organization not found")
	}

	return &types.Organization{}, nil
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
	sub, org := valuer.GenerateUUID(), valuer.GenerateUUID()
	orgs := fakeOrgs{id: org}
	s := &syncer{orgs: orgs, getter: users, setter: users, authz: az, seen: map[string]synced{}}
	id := authtypes.NewPrincipalUserIdentity(sub, org, valuer.MustNewEmail("ada@acme.io"), authtypes.IdentNProviderGateway)

	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-viewer"}))
	require.Len(t, users.created, 1, "first sight creates the user")
	assert.Equal(t, sub, users.created[0].ID, "with the token's ID")
	assert.Equal(t, []string{"signoz-viewer"}, users.roles[sub])

	users.roles[sub] = []string{"tampered"}
	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"tampered"}, users.roles[sub], "unchanged token roles are cached, no lookup")

	s.seen = map[string]synced{}
	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-editor"}))
	assert.Equal(t, [][2][]string{{{"tampered"}, {"signoz-editor"}}}, az.grants, "changed roles are regranted")
	assert.Equal(t, []string{"signoz-editor"}, users.roles[sub])
	assert.Len(t, users.created, 1)
}

// fakeServiceAccounts is the service_account and service_account_role rows;
// unused methods panic.
type fakeServiceAccounts struct {
	serviceaccount.Module
	sas   map[valuer.UUID]*serviceaccounttypes.ServiceAccountWithRoles
	roles map[string]valuer.UUID // role IDs by name
	// racing makes the next create lose to another request creating the same
	// service account.
	racing bool
}

func (f *fakeServiceAccounts) GetWithRoles(_ context.Context, _, id valuer.UUID) (*serviceaccounttypes.ServiceAccountWithRoles, error) {
	sa, ok := f.sas[id]
	if !ok {
		return nil, errors.New(errors.TypeNotFound, errors.CodeNotFound, "service account not found")
	}

	return sa, nil
}

func (f *fakeServiceAccounts) Create(_ context.Context, _ valuer.UUID, sa *serviceaccounttypes.ServiceAccount) error {
	f.sas[sa.ID] = serviceaccounttypes.NewServiceAccountWithRoles(sa, nil)
	if f.racing {
		f.racing = false

		return errors.New(errors.TypeAlreadyExists, errors.CodeAlreadyExists, "service account already exists")
	}

	return nil
}

func (f *fakeServiceAccounts) SetRoleByName(_ context.Context, _, id valuer.UUID, name string) (*serviceaccounttypes.ServiceAccountRole, error) {
	r := &serviceaccounttypes.ServiceAccountRole{RoleID: f.roles[name], Role: &authtypes.Role{Name: name}}
	f.sas[id].ServiceAccountRoles = append(f.sas[id].ServiceAccountRoles, r)

	return r, nil
}

func (f *fakeServiceAccounts) DeleteRole(_ context.Context, _, id, roleID valuer.UUID) error {
	f.sas[id].ServiceAccountRoles = slices.DeleteFunc(f.sas[id].ServiceAccountRoles, func(r *serviceaccounttypes.ServiceAccountRole) bool { return r.RoleID == roleID })

	return nil
}

func (f *fakeServiceAccounts) names(id valuer.UUID) []string {
	var names []string
	for _, r := range f.sas[id].ServiceAccountRoles {
		names = append(names, r.Role.Name)
	}
	slices.Sort(names)

	return names
}

func TestSync_ServiceAccount(t *testing.T) {
	sas := &fakeServiceAccounts{sas: map[valuer.UUID]*serviceaccounttypes.ServiceAccountWithRoles{},
		roles: map[string]valuer.UUID{"signoz-admin": valuer.GenerateUUID(), "signoz-viewer": valuer.GenerateUUID()}}
	sub, org := valuer.GenerateUUID(), valuer.GenerateUUID()
	s := &syncer{orgs: fakeOrgs{id: org}, sas: sas, seen: map[string]synced{}}
	id := authtypes.NewPrincipalServiceAccountIdentity(sub, org, valuer.MustNewEmail("ci@signozserviceaccount.com"), authtypes.IdentNProviderGateway)

	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-admin"}))
	require.Contains(t, sas.sas, sub, "first sight creates the service account with the token's ID")
	assert.Equal(t, "ci", sas.sas[sub].Name)
	assert.Equal(t, []string{"signoz-admin"}, sas.names(sub))

	s.seen = map[string]synced{}
	require.NoError(t, s.sync(t.Context(), id, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"signoz-viewer"}, sas.names(sub), "changed roles are set and the old ones revoked")

	sas.racing = true
	racer := authtypes.NewPrincipalServiceAccountIdentity(valuer.GenerateUUID(), org, valuer.MustNewEmail("cd@signozserviceaccount.com"), authtypes.IdentNProviderGateway)
	require.NoError(t, s.sync(t.Context(), racer, []string{"signoz-admin"}), "losing the create to another request is not an error")
	assert.Equal(t, []string{"signoz-admin"}, sas.names(racer.ServiceAccountID))
}

// fakeTuples is OpenFGA's tuple store.
type fakeTuples struct {
	authz.AuthZ
	tuples map[string]*openfgav1.TupleKey
	// conflicts is how many writes lose a race: another request writes the
	// same tuples first, and the write fails.
	conflicts int
}

func (f *fakeTuples) ReadTuples(_ context.Context, key *openfgav1.ReadRequestTupleKey) ([]*openfgav1.TupleKey, error) {
	var out []*openfgav1.TupleKey
	for _, t := range f.tuples {
		if t.GetUser() == key.GetUser() && t.GetRelation() == key.GetRelation() && strings.HasPrefix(t.GetObject(), key.GetObject()) {
			out = append(out, t)
		}
	}

	return out, nil
}

func (f *fakeTuples) Write(_ context.Context, additions, deletions []*openfgav1.TupleKey) error {
	for _, t := range deletions {
		delete(f.tuples, t.GetUser()+"|"+t.GetObject())
	}

	for _, t := range additions {
		f.tuples[t.GetUser()+"|"+t.GetObject()] = t
	}

	if f.conflicts > 0 {
		f.conflicts--

		return errors.New(errors.TypeInternal, errors.CodeInternal, "transactional write failed due to conflict")
	}

	return nil
}

func TestSync_GrantsOnly(t *testing.T) {
	az := &fakeTuples{tuples: map[string]*openfgav1.TupleKey{}}
	users := &fakeUsers{roles: map[valuer.UUID][]string{}}
	org := valuer.GenerateUUID()
	orgs := fakeOrgs{id: org}
	s := &syncer{orgs: orgs, authz: az, getter: users, setter: users, grantsOnly: true, seen: map[string]synced{}} // nil service accounts: touching them panics
	user := authtypes.NewPrincipalUserIdentity(valuer.GenerateUUID(), org, valuer.MustNewEmail("ada@acme.io"), authtypes.IdentNProviderGateway)

	roles := func() []string {
		var names []string
		for _, t := range az.tuples {
			names = append(names, t.GetObject()[strings.LastIndex(t.GetObject(), "/")+1:])
		}
		slices.Sort(names)

		return names
	}

	foreign := authtypes.NewPrincipalUserIdentity(valuer.GenerateUUID(), valuer.GenerateUUID(), valuer.MustNewEmail("eve@evil.io"), authtypes.IdentNProviderGateway)
	require.True(t, errors.Ast(s.sync(t.Context(), foreign, []string{"signoz-admin"}), errors.TypeUnauthenticated))
	assert.Empty(t, az.tuples, "a token for another org writes nothing")
	assert.Empty(t, users.created)

	require.NoError(t, s.sync(t.Context(), user, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"signoz-viewer"}, roles(), "first sight grants the token's roles")
	require.Contains(t, users.roles, user.UserID, "and creates the user's row")
	assert.Empty(t, users.roles[user.UserID], "without roles")

	require.NoError(t, s.sync(t.Context(), user, []string{"signoz-admin"}))
	assert.Equal(t, []string{"signoz-admin"}, roles(), "a role change replaces the grant")

	sa := authtypes.NewPrincipalServiceAccountIdentity(valuer.GenerateUUID(), org, valuer.MustNewEmail("bot@acme.io"), authtypes.IdentNProviderGateway)
	require.NoError(t, s.sync(t.Context(), sa, []string{"signoz-editor"}))
	assert.Equal(t, []string{"signoz-admin", "signoz-editor"}, roles(), "service accounts are granted the same way")
	assert.Len(t, users.created, 1, "and get no users row")

	az.conflicts = 1
	racer := authtypes.NewPrincipalUserIdentity(valuer.GenerateUUID(), org, valuer.MustNewEmail("bob@acme.io"), authtypes.IdentNProviderGateway)
	require.NoError(t, s.sync(t.Context(), racer, []string{"signoz-viewer"}), "losing a race to write the same grants is not an error")
	assert.Equal(t, []string{"signoz-admin", "signoz-editor", "signoz-viewer"}, roles())

	other := &syncer{orgs: orgs, authz: az, getter: users, setter: users, grantsOnly: true, seen: map[string]synced{}} // another replica
	require.NoError(t, other.sync(t.Context(), racer, []string{"signoz-editor"}))
	require.NoError(t, s.sync(t.Context(), racer, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"signoz-admin", "signoz-editor", "signoz-editor"}, roles(), "this replica's cached sync is still fresh")

	s.seen[racer.UserID.StringValue()] = synced{roles: "signoz-viewer", at: time.Now().Add(-syncTTL)}
	require.NoError(t, s.sync(t.Context(), racer, []string{"signoz-viewer"}))
	assert.Equal(t, []string{"signoz-admin", "signoz-editor", "signoz-viewer"}, roles(), "an expired sync reads and fixes the grants")
}
