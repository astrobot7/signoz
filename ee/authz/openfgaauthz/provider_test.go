package openfgaauthz

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/SigNoz/signoz/ee/authz/openfgaschema"
	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/instrumentation/instrumentationtest"
	"github.com/SigNoz/signoz/pkg/sqlstore"
	"github.com/SigNoz/signoz/pkg/sqlstore/sqlstoretest"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/valuer"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	openfgapkgserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestStart_GatewaySeedsManagedRoles(t *testing.T) {
	fga, err := openfgapkgserver.NewServerWithOpts(openfgapkgserver.WithDatastore(memory.New()))
	require.NoError(t, err)
	t.Cleanup(fga.Close)

	srv := grpc.NewServer()
	openfgav1.RegisterOpenFGAServiceServer(srv, fga)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("sa-token"), 0o600))

	org := valuer.GenerateUUID()
	store := sqlstoretest.New(sqlstore.Config{Provider: "sqlite"}, sqlmock.QueryMatcherRegexp)
	for range 2 {
		store.Mock().ExpectQuery(`SELECT (.+) FROM "organizations"`).WillReturnRows(store.Mock().NewRows([]string{"id"}).AddRow(org.StringValue()))
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	config := authz.Config{OpenFGA: authz.OpenFGAConfig{MaxTuplesPerWrite: 100, Gateway: authz.OpenFGAGatewayConfig{Address: lis.Addr().String(), Store: "dep-one", TokenFile: tokenFile}}}
	az, err := newOpenfgaProvider(ctx, instrumentationtest.New().ToProviderSettings(), config, store, openfgaschema.NewSchema().Get(ctx), nil, nil, nil, authtypes.NewRegistry())
	require.NoError(t, err)
	p := az.(*provider)

	go func() { _ = p.Start(ctx) }()
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	<-p.Healthy()

	anonymous := p.getAnonymousGrantTuples(org)[0]
	assert.Eventually(t, func() bool {
		got, err := p.ReadTuples(ctx, &openfgav1.ReadRequestTupleKey{User: anonymous.GetUser(), Relation: anonymous.GetRelation(), Object: anonymous.GetObject()})
		return err == nil && len(got) == 1
	}, 5*time.Second, 50*time.Millisecond, "the anonymous grant is written")

	managed := p.getManagedRoleTransactionTuples(org)
	require.NotEmpty(t, managed)
	got, err := p.ReadTuples(ctx, &openfgav1.ReadRequestTupleKey{User: managed[0].GetUser(), Relation: managed[0].GetRelation(), Object: managed[0].GetObject()})
	require.NoError(t, err)
	assert.Len(t, got, 1, "managed role permissions are written")

	assert.NoError(t, p.seed(ctx), "seeding again on restart skips existing tuples")
}
