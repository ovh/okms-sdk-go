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
	"testing"

	"github.com/google/uuid"
	"github.com/ovh/okms-sdk-go/internal/utils"
	"github.com/ovh/okms-sdk-go/mocks"
	"github.com/ovh/okms-sdk-go/types"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// newListServer starts a test KMS that answers every request with the given JSON body and
// records the query of the last request.
func newListServer(t *testing.T, body string) (*Client, *url.Values) {
	t.Helper()
	query := &url.Values{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*query = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	client, err := NewRestAPIClientWithHttp(srv.URL, srv.Client())
	require.NoError(t, err)
	return client, query
}

const listedConsumers = `[{"type":"instance","urn":"urn:v1:eu:resource:publicCloudProject:p1/instance/i1","createdAt":"2026-12-24T10:00:00Z"}]`

func TestListServiceKeys_WithConsumers(t *testing.T) {
	okmsId := uuid.New()
	keyId := uuid.New()
	client, query := newListServer(t, `{"objects_list":[{"id":"`+keyId.String()+`","consumerCount":1,"consumers":`+listedConsumers+`}],"is_truncated":false}`)

	_, err := client.ListServiceKeys(context.Background(), okmsId, nil, nil, nil)
	require.NoError(t, err)
	require.False(t, query.Has("withConsumers"), "withConsumers must not be sent without the option")

	resp, err := client.ListServiceKeys(context.Background(), okmsId, nil, nil, nil, WithConsumers())
	require.NoError(t, err)
	require.Equal(t, "true", query.Get("withConsumers"))
	require.Len(t, resp.ObjectsList, 1)
	require.NotNil(t, resp.ObjectsList[0].ConsumerCount)
	require.EqualValues(t, 1, *resp.ObjectsList[0].ConsumerCount)
	require.NotNil(t, resp.ObjectsList[0].Consumers)
	require.Len(t, *resp.ObjectsList[0].Consumers, 1)
	require.Equal(t, "instance", (*resp.ObjectsList[0].Consumers)[0].Type)
}

func TestListSecretV2_WithConsumers(t *testing.T) {
	okmsId := uuid.New()
	client, query := newListServer(t, `[{"path":"app/db","consumerCount":1,"consumers":`+listedConsumers+`}]`)

	_, err := client.ListSecretV2(context.Background(), okmsId, nil, nil)
	require.NoError(t, err)
	require.False(t, query.Has("withConsumers"), "withConsumers must not be sent without the option")

	resp, err := client.ListSecretV2(context.Background(), okmsId, nil, nil, WithConsumers())
	require.NoError(t, err)
	require.Equal(t, "true", query.Get("withConsumers"))
	require.Len(t, resp.ListSecretV2Response, 1)
	require.NotNil(t, resp.ListSecretV2Response[0].Consumers)
	require.Len(t, *resp.ListSecretV2Response[0].Consumers, 1)
}

// isWithConsumers matches the options of a call that sets [WithConsumers].
func isWithConsumers(opt RequestOption) bool {
	return requestOptions([]RequestOption{opt}).WithConsumers
}

func TestKeyIter_WithConsumers(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()
	contToken := "abcdef"
	keys := []types.GetServiceKeyResponse{{Id: uuid.New()}, {Id: uuid.New()}}

	mc.EXPECT().ListServiceKeys(mock.Anything, okmsId, (*string)(nil), (*uint32)(nil), (*types.KeyStates)(nil), mock.MatchedBy(isWithConsumers)).
		Return(&types.ListServiceKeysResponse{ObjectsList: keys[:1], ContinuationToken: contToken, IsTruncated: true}, nil).
		Once()
	mc.EXPECT().ListServiceKeys(mock.Anything, okmsId, &contToken, (*uint32)(nil), (*types.KeyStates)(nil), mock.MatchedBy(isWithConsumers)).
		Return(&types.ListServiceKeysResponse{ObjectsList: keys[1:]}, nil).
		Once()

	i := 0
	for key, err := range client.ListAllServiceKeys(okmsId, nil, nil, WithConsumers()).Iter(context.Background()) {
		require.NoError(t, err)
		require.Equal(t, keys[i].Id, key.Id)
		i++
	}
	require.Equal(t, len(keys), i)
}

func TestSecretIter_WithConsumers(t *testing.T) {
	mc := mocks.NewAPIMock(t)
	client := Client{mc}
	okmsId := uuid.New()
	cursor := "abcdef"
	secrets := types.ListSecretV2Response{{Path: utils.PtrTo("a")}, {Path: utils.PtrTo("b")}}

	mc.EXPECT().ListSecretV2(mock.Anything, okmsId, (*uint32)(nil), (*string)(nil), mock.MatchedBy(isWithConsumers)).
		Return(&types.ListSecretV2ResponseWithPagination{ListSecretV2Response: secrets[:1], PageCursorNext: cursor}, nil).
		Once()
	mc.EXPECT().ListSecretV2(mock.Anything, okmsId, (*uint32)(nil), &cursor, mock.MatchedBy(isWithConsumers)).
		Return(&types.ListSecretV2ResponseWithPagination{ListSecretV2Response: secrets[1:]}, nil).
		Once()

	i := 0
	for secret, err := range client.ListAllSecrets(okmsId, nil, WithConsumers()).Iter(context.Background()) {
		require.NoError(t, err)
		require.Equal(t, secrets[i].Path, secret.Path)
		i++
	}
	require.Equal(t, len(secrets), i)
}
