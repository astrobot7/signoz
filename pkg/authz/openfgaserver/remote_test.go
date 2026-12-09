package openfgaserver

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/instrumentation/instrumentationtest"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/language/pkg/go/transformer"
	openfgapkgserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestRemote(t *testing.T) {
	fga, err := openfgapkgserver.NewServerWithOpts(openfgapkgserver.WithDatastore(memory.New()))
	require.NoError(t, err)
	t.Cleanup(fga.Close)

	// api-gateway stands in: it records the token each call carries.
	var tokens []string
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		tokens = append(tokens, metadata.ValueFromIncomingContext(ctx, "authorization")...)
		return next(ctx, req)
	}))
	openfgav1.RegisterOpenFGAServiceServer(srv, fga)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("sa-token\n"), 0o600))

	config := authz.Config{OpenFGA: authz.OpenFGAConfig{MaxTuplesPerWrite: 100, Gateway: authz.OpenFGAGatewayConfig{Address: lis.Addr().String(), Store: "dep-one", TokenFile: tokenFile}}}
	model := "module base\n\ntype user\n\ntype role\n  relations\n    define assignee: [user]\n"
	server, err := NewOpenfgaServer(context.Background(), instrumentationtest.New().ToProviderSettings(), config, nil, []transformer.ModuleFile{{Name: "base.fga", Contents: model}}, nil)
	require.NoError(t, err)

	go func() { _ = server.Start(context.Background()) }()
	<-server.Healthy()
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	stores, err := fga.ListStores(context.Background(), &openfgav1.ListStoresRequest{})
	require.NoError(t, err)
	require.Len(t, stores.GetStores(), 1)
	assert.Equal(t, "dep-one", stores.GetStores()[0].GetName(), "the store is named after the deployment")

	tuple := &openfgav1.TupleKey{User: "user:u1", Relation: "assignee", Object: "role:admin"}
	require.NoError(t, server.Write(context.Background(), []*openfgav1.TupleKey{tuple}, nil))

	got, err := server.BatchCheck(context.Background(), map[string]*openfgav1.TupleKey{"0": tuple})
	require.NoError(t, err)
	assert.True(t, got["0"].Authorized)

	require.NotEmpty(t, tokens)
	for _, token := range tokens {
		assert.Equal(t, "Bearer sa-token", token)
	}
}

func TestGetOrCreateStore(t *testing.T) {
	fga, err := openfgapkgserver.NewServerWithOpts(openfgapkgserver.WithDatastore(memory.New()))
	require.NoError(t, err)
	t.Cleanup(fga.Close)

	ctx := context.Background()
	server := &Server{openfgaServer: fga}
	create := func(name string) string {
		store, err := fga.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: name})
		require.NoError(t, err)

		return store.GetId()
	}

	for range 60 { // more than a page of other deployments' stores
		create("other")
	}
	mine := create("dep-one")

	got, err := server.getOrCreateStore(ctx, "dep-one")
	require.NoError(t, err)
	assert.Equal(t, mine, got, "the store past the first page is found")

	create("dep-one") // another replica created one too
	got, err = server.getOrCreateStore(ctx, "dep-one")
	require.NoError(t, err)
	assert.Equal(t, mine, got, "every replica picks the oldest")

	created, err := server.getOrCreateStore(ctx, "dep-two")
	require.NoError(t, err)
	stores, err := fga.ListStores(ctx, &openfgav1.ListStoresRequest{Name: "dep-two"})
	require.NoError(t, err)
	require.Len(t, stores.GetStores(), 1)
	assert.Equal(t, stores.GetStores()[0].GetId(), created, "a missing store is created")
}
