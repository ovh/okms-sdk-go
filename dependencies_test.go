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
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/ovh/okms-sdk-go/internal/utils"
	"github.com/ovh/okms-sdk-go/mocks"
	"github.com/ovh/okms-sdk-go/types"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// dependencyRequest is what the test server saw of the last request.
type dependencyRequest struct {
	method string
	path   string
	query  url.Values
	header http.Header
}

// newDependencyServer starts a test KMS that answers every request with the given status, body
// and X-Pagination-Cursor-Next header (when not empty), and records the last request.
func newDependencyServer(t *testing.T, status int, body, cursorNext string) (*Client, *dependencyRequest) {
	t.Helper()
	rec := &dependencyRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.method = r.Method
		rec.path = r.URL.Path
		rec.query = r.URL.Query()
		rec.header = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		if cursorNext != "" {
			w.Header().Set("X-Pagination-Cursor-Next", cursorNext)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	client, err := NewRestAPIClientWithHttp(srv.URL, srv.Client())
	require.NoError(t, err)
	return client, rec
}

func TestListServiceKeyDependencies(t *testing.T) {
	okmsId := uuid.New()
	keyA, keyB := uuid.New(), uuid.New()
	body := `[{"id":"` + keyA.String() + `","urn":"urn:v1:eu:resource:okms:` + okmsId.String() + `/serviceKey/` + keyA.String() + `",` +
		`"provider":{"urn":"urn:v1:eu:resource:publicCloudProject:pr0j","type":"publicCloudProject","createdAt":"2026-11-13T10:00:00Z"},` +
		`"consumerCount":1,"consumers":[{"urn":"urn:v1:eu:resource:publicCloudProject:pr0j/volume/5e0f","type":"publicCloudProject/volume","createdAt":"2026-11-13T10:00:00Z","additionalInfo":"vol"}]}]`
	client, rec := newDependencyServer(t, http.StatusOK, body, "next-cursor")

	resp, err := client.ListServiceKeyDependencies(context.Background(), okmsId, &types.ListServiceKeyDependenciesParams{
		KeyId:             &[]uuid.UUID{keyA, keyB},
		Urn:               &[]string{"volume/5e0f", "pr0j"},
		Type:              &[]string{"project", "publicCloudDatabase"},
		XPaginationSize:   utils.PtrTo[uint32](10),
		XPaginationCursor: utils.PtrTo("cursor-1"),
	})
	require.NoError(t, err)

	require.Equal(t, http.MethodGet, rec.method)
	require.Equal(t, "/api/"+okmsId.String()+"/v1/serviceKeyDependency", rec.path)
	require.Equal(t, url.Values{
		"keyId": {keyA.String(), keyB.String()},
		"urn":   {"volume/5e0f", "pr0j"},
		"type":  {"project", "publicCloudDatabase"},
	}, rec.query)
	require.Equal(t, "10", rec.header.Get("X-Pagination-Size"))
	require.Equal(t, "cursor-1", rec.header.Get("X-Pagination-Cursor"))

	require.Equal(t, "next-cursor", resp.PageCursorNext)
	require.Len(t, resp.ListServiceKeyDependencyResponse, 1)
	dep := resp.ListServiceKeyDependencyResponse[0]
	require.Equal(t, keyA, dep.Id)
	require.NotNil(t, dep.Urn)
	require.Equal(t, "urn:v1:eu:resource:okms:"+okmsId.String()+"/serviceKey/"+keyA.String(), *dep.Urn)
	require.NotNil(t, dep.Provider)
	require.Equal(t, "publicCloudProject", dep.Provider.Type)
	require.Equal(t, int32(1), *dep.ConsumerCount)
	require.Len(t, *dep.Consumers, 1)
	require.Equal(t, "publicCloudProject/volume", (*dep.Consumers)[0].Type)
}

func TestListSecretDependencies(t *testing.T) {
	okmsId := uuid.New()
	body := `[{"path":"app/db/password","urn":"urn:v1:eu:resource:okms:` + okmsId.String() + `/secret/app%2Fdb%2Fpassword",` +
		`"consumerCount":2,"consumers":[` +
		`{"urn":"urn:v1:eu:resource:publicCloudDatabase:db1","type":"publicCloudDatabase","createdAt":"2026-11-13T10:00:00Z"},` +
		`{"urn":"urn:v1:eu:resource:publicCloudDatabase:db2","type":"publicCloudDatabase","createdAt":"2026-11-13T10:00:00Z"}]}]`
	client, rec := newDependencyServer(t, http.StatusOK, body, "next-cursor")

	resp, err := client.ListSecretDependencies(context.Background(), okmsId, &types.ListSecretDependenciesParams{
		Path:              &[]string{"app/db/password", "my secret&co"},
		Urn:               &[]string{"app%2Fdb", "db1"},
		Type:              &[]string{"publicCloudDatabase", "project"},
		XPaginationSize:   utils.PtrTo[uint32](25),
		XPaginationCursor: utils.PtrTo("cursor-1"),
	})
	require.NoError(t, err)

	require.Equal(t, http.MethodGet, rec.method)
	require.Equal(t, "/api/"+okmsId.String()+"/v2/secretDependency", rec.path)
	require.Equal(t, url.Values{
		"path": {"app/db/password", "my secret&co"},
		"urn":  {"app%2Fdb", "db1"},
		"type": {"publicCloudDatabase", "project"},
	}, rec.query)
	require.Equal(t, "25", rec.header.Get("X-Pagination-Size"))
	require.Equal(t, "cursor-1", rec.header.Get("X-Pagination-Cursor"))

	require.Equal(t, "next-cursor", resp.PageCursorNext)
	require.Len(t, resp.ListSecretDependencyResponse, 1)
	dep := resp.ListSecretDependencyResponse[0]
	require.Equal(t, "app/db/password", dep.Path)
	require.NotNil(t, dep.Urn)
	require.Equal(t, "urn:v1:eu:resource:okms:"+okmsId.String()+"/secret/app%2Fdb%2Fpassword", *dep.Urn)
	require.Nil(t, dep.Provider)
	require.Equal(t, int32(2), *dep.ConsumerCount)
	require.Len(t, *dep.Consumers, 2)
}

// TestListDependencies_NoParams checks that nil params (as on ListSecretV2, which always sends params)
// and empty params send no filter and no pagination header, and that a last page has no next cursor.
func TestListDependencies_NoParams(t *testing.T) {
	okmsId := uuid.New()

	tcs := []struct {
		name string
		path string
		call func(ctx context.Context, c *Client) (cursorNext string, n int, err error)
	}{
		{
			name: "ListServiceKeyDependencies nil params",
			path: "/api/" + okmsId.String() + "/v1/serviceKeyDependency",
			call: func(ctx context.Context, c *Client) (string, int, error) {
				resp, err := c.ListServiceKeyDependencies(ctx, okmsId, nil)
				if err != nil {
					return "", 0, err
				}
				return resp.PageCursorNext, len(resp.ListServiceKeyDependencyResponse), nil
			},
		},
		{
			name: "ListServiceKeyDependencies empty params",
			path: "/api/" + okmsId.String() + "/v1/serviceKeyDependency",
			call: func(ctx context.Context, c *Client) (string, int, error) {
				resp, err := c.ListServiceKeyDependencies(ctx, okmsId, &types.ListServiceKeyDependenciesParams{})
				if err != nil {
					return "", 0, err
				}
				return resp.PageCursorNext, len(resp.ListServiceKeyDependencyResponse), nil
			},
		},
		{
			name: "ListSecretDependencies nil params",
			path: "/api/" + okmsId.String() + "/v2/secretDependency",
			call: func(ctx context.Context, c *Client) (string, int, error) {
				resp, err := c.ListSecretDependencies(ctx, okmsId, nil)
				if err != nil {
					return "", 0, err
				}
				return resp.PageCursorNext, len(resp.ListSecretDependencyResponse), nil
			},
		},
		{
			name: "ListSecretDependencies empty params",
			path: "/api/" + okmsId.String() + "/v2/secretDependency",
			call: func(ctx context.Context, c *Client) (string, int, error) {
				resp, err := c.ListSecretDependencies(ctx, okmsId, &types.ListSecretDependenciesParams{})
				if err != nil {
					return "", 0, err
				}
				return resp.PageCursorNext, len(resp.ListSecretDependencyResponse), nil
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			client, rec := newDependencyServer(t, http.StatusOK, "[]", "")
			cursorNext, n, err := tc.call(context.Background(), client)
			require.NoError(t, err)
			require.Equal(t, http.MethodGet, rec.method)
			require.Equal(t, tc.path, rec.path)
			require.Empty(t, rec.query)
			require.Empty(t, rec.header.Get("X-Pagination-Size"))
			require.Empty(t, rec.header.Get("X-Pagination-Cursor"))
			require.Empty(t, cursorNext)
			require.Zero(t, n)
		})
	}
}

// TestListDependencies_Error checks that a KMS error is mapped as on the other list methods.
func TestListDependencies_Error(t *testing.T) {
	okmsId := uuid.New()
	const body = `{"error_code":17125377,"error_id":"err-1","errors":["invalid filter"],"request_id":"req-1"}`

	tcs := []struct {
		name string
		call func(ctx context.Context, c *Client) (any, error)
	}{
		{
			name: "ListServiceKeyDependencies",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.ListServiceKeyDependencies(ctx, okmsId, &types.ListServiceKeyDependenciesParams{Type: &[]string{"bad-type"}})
			},
		},
		{
			name: "ListSecretDependencies",
			call: func(ctx context.Context, c *Client) (any, error) {
				return c.ListSecretDependencies(ctx, okmsId, &types.ListSecretDependenciesParams{Type: &[]string{"bad-type"}})
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newDependencyServer(t, http.StatusBadRequest, body, "")

			_, refErr := client.ListSecretV2(context.Background(), okmsId, nil, nil)
			require.Error(t, refErr)

			resp, err := tc.call(context.Background(), client)
			require.Error(t, err)
			require.Nil(t, resp)
			require.Equal(t, refErr.Error(), err.Error(), "the error must be mapped as ListSecretV2 does")

			var httpErr httpError
			require.True(t, errors.As(err, &httpErr))
			require.Equal(t, http.StatusBadRequest, httpErr.code)
			kmsErr := AsKmsError(err)
			require.NotNil(t, kmsErr)
			require.Equal(t, ErrorCode(17125377), kmsErr.ErrorCode)
			require.Equal(t, "err-1", kmsErr.ErrorId)
			require.Equal(t, "req-1", kmsErr.RequestId)
		})
	}
}

func TestServiceKeyDependencyIter(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()
	keyId := uuid.New()
	params := &types.ListServiceKeyDependenciesParams{
		KeyId:           &[]uuid.UUID{keyId},
		Type:            &[]string{"project"},
		XPaginationSize: utils.PtrTo[uint32](10),
	}

	contToken := "abcdef"
	deps := []types.ServiceKeyDependency{{Id: uuid.New()}, {Id: uuid.New()}, {Id: uuid.New()}}

	mc.EXPECT().ListServiceKeyDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListServiceKeyDependenciesParams) bool {
		return p.XPaginationCursor == nil && p.KeyId == params.KeyId && p.Type == params.Type && p.XPaginationSize == params.XPaginationSize
	})).
		Return(&types.ListServiceKeyDependencyResponseWithPagination{ListServiceKeyDependencyResponse: deps[:2], PageCursorNext: contToken}, nil).
		Once()
	mc.EXPECT().ListServiceKeyDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListServiceKeyDependenciesParams) bool {
		return p.XPaginationCursor != nil && *p.XPaginationCursor == contToken && p.KeyId == params.KeyId && p.Type == params.Type
	})).
		Return(&types.ListServiceKeyDependencyResponseWithPagination{ListServiceKeyDependencyResponse: deps[2:]}, nil).
		Once()

	i := 0
	for dep, err := range client.ListAllServiceKeyDependencies(okmsId, params).Iter(context.Background()) {
		require.NoError(t, err)
		require.EqualValues(t, &deps[i], dep)
		i++
	}
	require.Equal(t, len(deps), i)
	require.Nil(t, params.XPaginationCursor, "the caller's params must not be modified")
}

func TestServiceKeyDependencyIter_error(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()

	contToken := "abcdef"
	deps := []types.ServiceKeyDependency{{Id: uuid.New()}, {Id: uuid.New()}}

	mc.EXPECT().ListServiceKeyDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListServiceKeyDependenciesParams) bool {
		return p.XPaginationCursor == nil
	})).
		Return(&types.ListServiceKeyDependencyResponseWithPagination{ListServiceKeyDependencyResponse: deps, PageCursorNext: contToken}, nil).
		Once()
	mc.EXPECT().ListServiceKeyDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListServiceKeyDependenciesParams) bool {
		return p.XPaginationCursor != nil && *p.XPaginationCursor == contToken
	})).
		Return(nil, errors.New("Failure")).
		Once()

	i := 0
	for dep, err := range client.ListAllServiceKeyDependencies(okmsId, nil).Iter(context.Background()) {
		if i > 1 {
			require.Error(t, err)
			require.Nil(t, dep)
		} else {
			require.NoError(t, err)
			require.EqualValues(t, &deps[i], dep)
		}
		i++
	}
	require.Equal(t, 3, i)
}

func TestSecretDependencyIter(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()
	params := &types.ListSecretDependenciesParams{
		Path: &[]string{"a", "b", "c"},
		Urn:  &[]string{"db1"},
	}

	contToken := "abcdef"
	deps := []types.SecretDependency{{Path: "a"}, {Path: "b"}, {Path: "c"}}

	mc.EXPECT().ListSecretDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListSecretDependenciesParams) bool {
		return p.XPaginationCursor == nil && p.Path == params.Path && p.Urn == params.Urn
	})).
		Return(&types.ListSecretDependencyResponseWithPagination{ListSecretDependencyResponse: deps[:1], PageCursorNext: contToken}, nil).
		Once()
	mc.EXPECT().ListSecretDependencies(mock.Anything, okmsId, mock.MatchedBy(func(p *types.ListSecretDependenciesParams) bool {
		return p.XPaginationCursor != nil && *p.XPaginationCursor == contToken && p.Path == params.Path && p.Urn == params.Urn
	})).
		Return(&types.ListSecretDependencyResponseWithPagination{ListSecretDependencyResponse: deps[1:]}, nil).
		Once()

	i := 0
	for dep, err := range client.ListAllSecretDependencies(okmsId, params).Iter(context.Background()) {
		require.NoError(t, err)
		require.EqualValues(t, &deps[i], dep)
		i++
	}
	require.Equal(t, len(deps), i)
	require.Nil(t, params.XPaginationCursor, "the caller's params must not be modified")
}

func TestSecretDependencyIter_error(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()

	mc.EXPECT().ListSecretDependencies(mock.Anything, okmsId, mock.Anything).
		Return(nil, errors.New("Failure")).
		Once()

	i := 0
	for dep, err := range client.ListAllSecretDependencies(okmsId, nil).Iter(context.Background()) {
		require.Error(t, err)
		require.Nil(t, dep)
		i++
	}
	require.Equal(t, 1, i)
}
