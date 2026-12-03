// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
// file except in compliance with the License. You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under
// the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF
// ANY KIND, either express or implied. See the License for the specific language
// governing permissions and limitations under the License.

package okms

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/ovh/okms-sdk-go/internal/utils"
	"github.com/ovh/okms-sdk-go/types"
	"github.com/stretchr/testify/require"
)

// recordedRequest is what the test server saw of the last request.
type recordedRequest struct {
	method string
	path   string
	query  string
}

// newRecordingServer starts a test KMS that answers every request with an empty JSON object
// and records the method, path and raw query of the last request.
func newRecordingServer(t *testing.T) (*Client, *recordedRequest) {
	t.Helper()
	rec := &recordedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.method = r.Method
		rec.path = r.URL.Path
		rec.query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)

	client, err := NewRestAPIClientWithHttp(srv.URL, srv.Client())
	require.NoError(t, err)
	return client, rec
}

func TestForceOption(t *testing.T) {
	okmsId := uuid.New()
	keyId := uuid.New()
	const path = "app/db"

	tcs := []struct {
		name   string
		method string
		path   string
		call   func(ctx context.Context, c *Client, opts ...RequestOption) error
	}{
		{
			name:   "DeleteServiceKey",
			method: http.MethodDelete,
			path:   "/api/" + okmsId.String() + "/v1/servicekey/" + keyId.String(),
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.DeleteServiceKey(ctx, okmsId, keyId, opts...)
			},
		},
		{
			name:   "DeleteSecretV2",
			method: http.MethodDelete,
			path:   "/api/" + okmsId.String() + "/v2/secret/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.DeleteSecretV2(ctx, okmsId, path, opts...)
			},
		},
		{
			name:   "PutSecretV2",
			method: http.MethodPut,
			path:   "/api/" + okmsId.String() + "/v2/secret/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				_, err := c.PutSecretV2(ctx, okmsId, path, nil, types.PutSecretV2Request{}, opts...)
				return err
			},
		},
		{
			name:   "PostSecretVersionV2",
			method: http.MethodPost,
			path:   "/api/" + okmsId.String() + "/v2/secret/" + path + "/version",
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				_, err := c.PostSecretVersionV2(ctx, okmsId, path, nil, types.PostSecretVersionV2Request{}, opts...)
				return err
			},
		},
		{
			name:   "PutSecretVersionV2",
			method: http.MethodPut,
			path:   "/api/" + okmsId.String() + "/v2/secret/" + path + "/version/3",
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				_, err := c.PutSecretVersionV2(ctx, okmsId, path, 3, types.PutSecretVersionV2Request{}, opts...)
				return err
			},
		},
		{
			name:   "PostSecretRequest",
			method: http.MethodPost,
			path:   "/api/" + okmsId.String() + "/v1/secret/data/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				_, err := c.PostSecretRequest(ctx, okmsId, path, types.PostSecretRequest{}, opts...)
				return err
			},
		},
		{
			name:   "DeleteSecretRequest",
			method: http.MethodDelete,
			path:   "/api/" + okmsId.String() + "/v1/secret/data/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.DeleteSecretRequest(ctx, okmsId, path, opts...)
			},
		},
		{
			name:   "DeleteSecretVersions",
			method: http.MethodPost,
			path:   "/api/" + okmsId.String() + "/v1/secret/delete/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.DeleteSecretVersions(ctx, okmsId, path, []uint32{1}, opts...)
			},
		},
		{
			name:   "PutSecretDestroy",
			method: http.MethodPut,
			path:   "/api/" + okmsId.String() + "/v1/secret/destroy/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.PutSecretDestroy(ctx, okmsId, path, []uint32{1}, opts...)
			},
		},
		{
			name:   "DeleteSecretMetadata",
			method: http.MethodDelete,
			path:   "/api/" + okmsId.String() + "/v1/secret/metadata/" + path,
			call: func(ctx context.Context, c *Client, opts ...RequestOption) error {
				return c.DeleteSecretMetadata(ctx, okmsId, path, opts...)
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			client, rec := newRecordingServer(t)

			t.Run("without option", func(t *testing.T) {
				require.NoError(t, tc.call(context.Background(), client))
				require.Equal(t, tc.method, rec.method)
				require.Equal(t, tc.path, rec.path)
				require.Empty(t, rec.query, "no query parameter expected without WithForce")
			})

			t.Run("with WithForce", func(t *testing.T) {
				require.NoError(t, tc.call(context.Background(), client, WithForce()))
				require.Equal(t, tc.method, rec.method)
				require.Equal(t, tc.path, rec.path)
				require.Equal(t, "force=true", rec.query)
			})
		})
	}
}

// TestForceOption_KeepsCas checks that the force option is sent next to the cas parameter.
func TestForceOption_KeepsCas(t *testing.T) {
	okmsId := uuid.New()
	client, rec := newRecordingServer(t)

	_, err := client.PutSecretV2(context.Background(), okmsId, "app/db", utils.PtrTo[uint32](2), types.PutSecretV2Request{}, WithForce())
	require.NoError(t, err)
	q, err := url.ParseQuery(rec.query)
	require.NoError(t, err)
	require.Equal(t, url.Values{"cas": {"2"}, "force": {"true"}}, q)

	_, err = client.PostSecretVersionV2(context.Background(), okmsId, "app/db", utils.PtrTo[uint32](2), types.PostSecretVersionV2Request{})
	require.NoError(t, err)
	require.Equal(t, "cas=2", rec.query)
	require.False(t, strings.Contains(rec.query, "force"))
}
