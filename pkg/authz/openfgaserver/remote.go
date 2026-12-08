package openfgaserver

import (
	"context"
	"os"
	"strings"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// service is the part of OpenFGA's API the server calls, whether OpenFGA runs
// embedded or in api-gateway.
type service interface {
	ListStores(context.Context, *openfgav1.ListStoresRequest) (*openfgav1.ListStoresResponse, error)
	CreateStore(context.Context, *openfgav1.CreateStoreRequest) (*openfgav1.CreateStoreResponse, error)
	ReadAuthorizationModels(context.Context, *openfgav1.ReadAuthorizationModelsRequest) (*openfgav1.ReadAuthorizationModelsResponse, error)
	WriteAuthorizationModel(context.Context, *openfgav1.WriteAuthorizationModelRequest) (*openfgav1.WriteAuthorizationModelResponse, error)
	Read(context.Context, *openfgav1.ReadRequest) (*openfgav1.ReadResponse, error)
	Write(context.Context, *openfgav1.WriteRequest) (*openfgav1.WriteResponse, error)
	BatchCheck(context.Context, *openfgav1.BatchCheckRequest) (*openfgav1.BatchCheckResponse, error)
	ListObjects(context.Context, *openfgav1.ListObjectsRequest) (*openfgav1.ListObjectsResponse, error)
	Close()
}

// remote is api-gateway's OpenFGA, which SigNoz Cloud uses so that one service
// owns every deployment's permissions.
type remote struct {
	conn   *grpc.ClientConn
	client openfgav1.OpenFGAServiceClient
}

func newRemote(config authz.OpenFGAGatewayConfig) (*remote, error) {
	creds := insecure.NewCredentials()
	if config.CAFile != "" {
		tls, err := credentials.NewClientTLSFromFile(config.CAFile, "")
		if err != nil {
			return nil, errors.Wrapf(err, errors.TypeInvalidInput, errors.CodeInvalidInput, "cannot load %s", config.CAFile)
		}

		creds = tls
	}

	conn, err := grpc.NewClient(config.Address, grpc.WithTransportCredentials(creds), grpc.WithPerRPCCredentials(tokenFile{path: config.TokenFile, secure: config.CAFile != ""}))
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeInvalidInput, errors.CodeInvalidInput, "cannot connect to %s", config.Address)
	}

	return &remote{conn: conn, client: openfgav1.NewOpenFGAServiceClient(conn)}, nil
}

func (r *remote) ListStores(ctx context.Context, req *openfgav1.ListStoresRequest) (*openfgav1.ListStoresResponse, error) {
	return r.client.ListStores(ctx, req)
}

func (r *remote) CreateStore(ctx context.Context, req *openfgav1.CreateStoreRequest) (*openfgav1.CreateStoreResponse, error) {
	return r.client.CreateStore(ctx, req)
}

func (r *remote) ReadAuthorizationModels(ctx context.Context, req *openfgav1.ReadAuthorizationModelsRequest) (*openfgav1.ReadAuthorizationModelsResponse, error) {
	return r.client.ReadAuthorizationModels(ctx, req)
}

func (r *remote) WriteAuthorizationModel(ctx context.Context, req *openfgav1.WriteAuthorizationModelRequest) (*openfgav1.WriteAuthorizationModelResponse, error) {
	return r.client.WriteAuthorizationModel(ctx, req)
}

func (r *remote) Read(ctx context.Context, req *openfgav1.ReadRequest) (*openfgav1.ReadResponse, error) {
	return r.client.Read(ctx, req)
}

func (r *remote) Write(ctx context.Context, req *openfgav1.WriteRequest) (*openfgav1.WriteResponse, error) {
	return r.client.Write(ctx, req)
}

func (r *remote) BatchCheck(ctx context.Context, req *openfgav1.BatchCheckRequest) (*openfgav1.BatchCheckResponse, error) {
	return r.client.BatchCheck(ctx, req)
}

func (r *remote) ListObjects(ctx context.Context, req *openfgav1.ListObjectsRequest) (*openfgav1.ListObjectsResponse, error) {
	return r.client.ListObjects(ctx, req)
}

func (r *remote) Close() {
	_ = r.conn.Close()
}

// tokenFile sends the service account token with every call. The file is read
// each time because the kubelet replaces the token before it expires.
type tokenFile struct {
	path   string
	secure bool
}

func (t tokenFile) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	token, err := os.ReadFile(t.path)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeInternal, errors.CodeInternal, "cannot read %s", t.path)
	}

	return map[string]string{"authorization": "Bearer " + strings.TrimSpace(string(token))}, nil
}

func (t tokenFile) RequireTransportSecurity() bool {
	return t.secure
}
