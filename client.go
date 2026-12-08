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
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/ovh/okms-sdk-go/internal"
	"github.com/ovh/okms-sdk-go/types"
	"golang.org/x/crypto/ssh"
)

const DefaultHTTPClientTimeout = 30 * time.Second

type Client struct {
	API
}

// WithCustomHeader adds additional HTTP headers that will be sent with every outgoing requests.
func (client *Client) WithCustomHeader(key, value string) *Client {
	client.SetCustomHeader(key, value)
	return client
}

// GenerateSymmetricKey asks the KMS to generate a symmetric key with the given bits length, name and usage. The keyCtx parameter can be left empty if not needed.
//
// Use [WithKeyId] to assign a specific UUID to the key.
func (client *Client) GenerateSymmetricKey(ctx context.Context, okmsId uuid.UUID, bitSize types.KeySizes, name string, protectionLevel types.ProtectionLevelEnum, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	var keyContext *string
	if keyCtx != "" {
		keyContext = &keyCtx
	}
	kTy := types.Oct
	body := types.CreateImportServiceKeyRequest{
		Context:         keyContext,
		Name:            name,
		Type:            &kTy,
		Operations:      &ops,
		Size:            &bitSize,
		Keys:            nil,
		ProtectionLevel: &protectionLevel,
	}
	for _, option := range opts {
		option(&body)
	}
	return client.CreateImportServiceKey(ctx, okmsId, nil, body)
}

// GenerateRSAKeyPair asks the KMS to generate an RSA asymmetric key-pair with the given bits length, name and usage. The keyCtx parameter can be left empty if not needed.
//
// Use [WithKeyId] to assign a specific UUID to the key.
func (client *Client) GenerateRSAKeyPair(ctx context.Context, okmsId uuid.UUID, bitSize types.KeySizes, name string, protectionLevel types.ProtectionLevelEnum, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	var keyContext *string
	if keyCtx != "" {
		keyContext = &keyCtx
	}
	kTy := types.RSA
	body := types.CreateImportServiceKeyRequest{
		Context:         keyContext,
		Name:            name,
		Type:            &kTy,
		Operations:      &ops,
		Size:            &bitSize,
		Keys:            nil,
		ProtectionLevel: &protectionLevel,
	}
	for _, option := range opts {
		option(&body)
	}
	return client.CreateImportServiceKey(ctx, okmsId, nil, body)
}

// GenerateECKeyPair asks the KMS to generate an EC asymmetric key-pair with the given elliptic curve, name and usage. The keyCtx parameter can be left empty if not needed.
//
// Use [WithKeyId] to assign a specific UUID to the key.
func (client *Client) GenerateECKeyPair(ctx context.Context, okmsId uuid.UUID, curve types.Curves, name string, protectionLevel types.ProtectionLevelEnum, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	var keyContext *string
	if keyCtx != "" {
		keyContext = &keyCtx
	}
	kTy := types.EC
	body := types.CreateImportServiceKeyRequest{
		Context:         keyContext,
		Name:            name,
		Type:            &kTy,
		Operations:      &ops,
		Curve:           &curve,
		Keys:            nil,
		ProtectionLevel: &protectionLevel,
	}
	for _, option := range opts {
		option(&body)
	}
	return client.CreateImportServiceKey(ctx, okmsId, nil, body)
}

func (client *Client) importJWK(ctx context.Context, okmsId uuid.UUID, jwk types.JsonWebKeyRequest, name, keyCtx string, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	var keyContext *string
	if keyCtx != "" {
		keyContext = &keyCtx
	}
	req := types.CreateImportServiceKeyRequest{
		Context: keyContext,
		Name:    name,
		Keys:    &[]types.JsonWebKeyRequest{jwk},
	}
	for _, option := range opts {
		option(&req)
	}
	format := types.Jwk
	return client.CreateImportServiceKey(ctx, okmsId, &format, req)
}

// ImportKey imports a key into the KMS. keyCtx can be left empty if not needed.
//
// Use [WithKeyId] to assign a specific UUID to the key.
//
// The accepted types of the key parameter are
//   - *rsa.PrivateKey and *rsa.PublicKey
//   - *ecdsa.PrivateKey and *ecdsa.PublicKey
//   - types.JsonWebKey and *types.JsonWebKey
//   - []byte for importing symmetric keys.
func (client *Client) ImportKey(ctx context.Context, okmsId uuid.UUID, key any, name, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	switch k := key.(type) {
	case types.JsonWebKeyRequest:
		return client.importJWK(ctx, okmsId, k, name, keyCtx, opts...)
	case *types.JsonWebKeyRequest:
		return client.importJWK(ctx, okmsId, *k, name, keyCtx, opts...)
	}
	jwk, err := types.NewJsonWebKey(key, ops, name)
	if err != nil {
		return nil, err
	}
	jwkRequest := types.JsonWebKeyRequest{
		Kid:    &jwk.Kid,
		KeyOps: jwk.KeyOps,
		Kty:    jwk.Kty,
		D:      jwk.D,
		E:      jwk.E,
		N:      jwk.N,
		P:      jwk.P,
		Q:      jwk.Q,
		Dp:     jwk.Dp,
		Dq:     jwk.Dq,
		Qi:     jwk.Qi,
		X:      jwk.X,
		Y:      jwk.Y,
		Crv:    jwk.Crv,
		K:      jwk.K,
	}
	return client.importJWK(ctx, okmsId, jwkRequest, name, keyCtx, opts...)
}

// ImportKeyPairPEM imports a PEM formated key into the KMS. keyCtx can be left empty if not needed.
//
// Use [WithKeyId] to assign a specific UUID to the key.
//
// Supported PEM types are:
//   - PKCS8
//   - PKCS1 private keys
//   - PKIX public keys
//   - SEC1
//   - OpenSSH private keys
func (client *Client) ImportKeyPairPEM(ctx context.Context, okmsId uuid.UUID, privateKeyPem []byte, name, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	block, _ := pem.Decode(privateKeyPem)
	if block == nil {
		return nil, errors.New("No key to import")
	}
	var k any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "PUBLIC KEY":
		k, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "RSA PUBLIC KEY":
		k, err = x509.ParsePKCS1PublicKey(block.Bytes)
	case "EC PUBLIC KEY":
		k, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "OPENSSH PRIVATE KEY":
		k, err = ssh.ParseRawPrivateKey(privateKeyPem)
	default:
		return nil, fmt.Errorf("Unsupported PEM type: %q", block.Type)
	}
	if err != nil {
		return nil, err
	}
	return client.ImportKey(ctx, okmsId, k, name, keyCtx, ops, opts...)
}

// ImportWrappedServiceKey imports a key that was wrapped (encrypted) with a transport key previously
// created in the KMS domain, so that the plain key material is never exposed outside the KMS.
//
// The wrapped material must be provided as a JWE Compact Serialization string, produced by
// wrapping the plaintext key material with the public part of the transport key identified by
// wrappingKeyID, using one of the supported [types.WrappingAlgorithms]. keyFormat describes the
// format of the plaintext key material that was wrapped. For an HSM import, which unwraps into the
// HSM's native encoding, it must be either empty, in which case the field is omitted, or [types.RAW].
//
// The KMS infers the key type, size and curve from the decrypted material.
//
// keyCtx can be left empty if not needed.
//
// Use [WithKeyID] to assign a specific UUID to the key.
//
// To import the key into the HSM, use [WithProtectionLevel] with [types.HSM]. The transport key must
// then itself be an HSM key, keyFormat must be empty or [types.RAW], and the key type must be declared with
// [WithKeyType], as the HSM never exposes the unwrapped material. The wrapped material is the raw
// key bytes for a [types.Oct] key, and a PKCS#8 DER private key for a [types.RSA] or [types.EC] key.
func (client *Client) ImportWrappedServiceKey(ctx context.Context, okmsId, wrappingKeyID uuid.UUID, ciphertext string, keyFormat types.KeyFormatTypes, name, keyCtx string, ops []types.CryptographicUsages, opts ...ServiceKeyOption) (*types.GetServiceKeyResponse, error) {
	var keyContext *string
	if keyCtx != "" {
		keyContext = &keyCtx
	}
	var keyFormatType *types.KeyFormatTypes
	if keyFormat != "" {
		keyFormatType = &keyFormat
	}
	body := types.CreateImportServiceKeyRequest{
		Context:    keyContext,
		Name:       name,
		Operations: &ops,
		WrappedKeys: &[]types.WrappedKeyEntry{
			{
				Ciphertext:    ciphertext,
				KeyFormatType: keyFormatType,
				WrappingKeyId: wrappingKeyID,
			},
		},
	}
	for _, option := range opts {
		option(&body)
	}
	return client.CreateImportServiceKey(ctx, okmsId, nil, body)
}

// ExportJwkPublicKey returns the public part of a key pair as a Json Web Key.
func (client *Client) ExportJwkPublicKey(ctx context.Context, okmsId, keyID uuid.UUID) (*types.JsonWebKeyResponse, error) {
	format := types.Jwk
	k, err := client.GetServiceKey(ctx, okmsId, keyID, &format)
	if err != nil {
		return nil, err
	}
	if k.Attributes != nil && (*k.Attributes)["state"] != "active" {
		return nil, fmt.Errorf("The key is not active (state is %q)", (*k.Attributes)["state"])
	}
	if k.Keys == nil || len(*k.Keys) == 0 {
		return nil, errors.New("The server returned no public key")
	}
	return &(*k.Keys)[0], nil
}

// ExportPublicKey returns the public part of a key pair as a [crypto.PublicKey].
//
// The returned key can then be cast into *rsa.PublicKey or *ecdsa.PublicKey.
func (client *Client) ExportPublicKey(ctx context.Context, okmsId, keyID uuid.UUID) (crypto.PublicKey, error) {
	k, err := client.ExportJwkPublicKey(ctx, okmsId, keyID)
	if err != nil {
		return nil, err
	}
	return k.PublicKey()
}

// apiClient is the main implementation of KMS rest api http client.
type apiClient struct {
	inner         internal.ClientWithResponsesInterface
	customHeaders map[string]string
}

// LeveledLogger represents loggers that can be used inside the client.
type LeveledLogger retryablehttp.LeveledLogger

// ClientConfig is used to configure Rest clients created using NewRestAPIClient().
type ClientConfig struct {
	Timeout    *time.Duration
	Retry      *RetryConfig
	Logger     LeveledLogger
	TlsCfg     *tls.Config
	Middleware func(http.RoundTripper) http.RoundTripper
}

type RetryConfig struct {
	RetryMax     int
	RetryWaitMin time.Duration
	RetryWaitMax time.Duration
}

type debugTransport struct {
	next http.RoundTripper
	out  io.Writer
}

// RoundTrip implements http.RoundTripper.
func (t *debugTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	data, _ := httputil.DumpRequestOut(r, true)
	fmt.Fprintf(os.Stderr, "REQUEST:\n%s\n", data)
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	data, _ = httputil.DumpResponse(resp, true)
	fmt.Fprintf(os.Stderr, "RESPONSE:\n%s\n", data)
	return resp, nil
}

// DebugTransport creates an http client middleware that will dump all the HTTP resquests and
// responses to the giver io.Writer. It can be passed to ClientConfig.Middleware.
func DebugTransport(out io.Writer) func(http.RoundTripper) http.RoundTripper {
	return func(rt http.RoundTripper) http.RoundTripper {
		if rt == nil {
			rt = http.DefaultTransport
		}
		if out == nil {
			out = os.Stderr
		}
		return &debugTransport{
			next: rt,
			out:  out,
		}
	}
}

// NewRestAPIClient creates and initializes a new HTTP connection to the KMS at url `endpoint`
// using the provided client configuration. It allows configuring retries, timeouts and loggers.
func NewRestAPIClient(endpoint string, clientCfg ClientConfig) (*Client, error) {
	client := retryablehttp.NewClient()
	client.HTTPClient.Timeout = DefaultHTTPClientTimeout
	client.Logger = nil

	client.HTTPClient.Transport.(*http.Transport).TLSClientConfig = clientCfg.TlsCfg
	if clientCfg.Logger != nil {
		client.Logger = clientCfg.Logger
	}

	if clientCfg.Timeout != nil {
		client.HTTPClient.Timeout = *clientCfg.Timeout
	}

	if clientCfg.Retry != nil {
		client.RetryMax = clientCfg.Retry.RetryMax
		if clientCfg.Retry.RetryWaitMin > 0 {
			client.RetryWaitMin = clientCfg.Retry.RetryWaitMin
		}
		if clientCfg.Retry.RetryWaitMax > 0 {
			client.RetryWaitMax = clientCfg.Retry.RetryWaitMax
		}
	}
	if clientCfg.Middleware != nil {
		client.HTTPClient.Transport = clientCfg.Middleware(client.HTTPClient.Transport)
	}

	client.ErrorHandler = retryablehttp.PassthroughErrorHandler

	return NewRestAPIClientWithHttp(endpoint, client.StandardClient())
}

// NewRestAPIClientWithHttp is a lower level constructor to create and initialize a new HTTP
// connection to the KMS at url `endpoint` using the provided [http.Client].
//
// The client must be configured with an appropriate tls.Config using client TLS certificates for authentication.
func NewRestAPIClientWithHttp(endpoint string, c *http.Client) (*Client, error) {
	restClient := &apiClient{}
	baseUrl := strings.TrimRight(endpoint, "/")
	client, err := internal.NewClientWithResponses(baseUrl, internal.WithHTTPClient(c), internal.WithRequestEditorFn(restClient.addRequestHeaders))

	if err != nil {
		return nil, fmt.Errorf("Failed to initialize KMS REST client: %w", err)
	}
	restClient.inner = client
	return &Client{restClient}, nil
}

// InternalHttpClient is the low level, internal http client generated by oapi-codegen.
// It may be used as an escape hatch to some low level features. Use at your own risk.
type InternalHttpClient = internal.Client

// GetInternalClient returns the internal client wrapped.
// It is an escape hatch to some low level features. Use at your own risk.
func (client *apiClient) GetInternalClient() *InternalHttpClient {
	c := client.inner.(*internal.ClientWithResponses)
	return c.ClientInterface.(*internal.Client)
}

func (client *apiClient) SetCustomHeader(key, value string) {
	if client.customHeaders == nil {
		client.customHeaders = make(map[string]string)
	}
	client.customHeaders[key] = value
}

func (client *apiClient) addRequestHeaders(ctx context.Context, req *http.Request) error {
	for k, v := range client.customHeaders {
		req.Header.Set(k, v)
	}
	if ctxHdrs := getContextHeaders(ctx); ctxHdrs != nil {
		for k, v := range ctxHdrs {
			req.Header.Set(k, v)
		}
	}
	return nil
}

// func (client *apiClient) Ping(ctx context.Context) error {
// 	_, err := client.GenerateRandomBytes(ctx, 1)
// 	return err
// }

// func (client *apiClient) GenerateRandomBytes(ctx context.Context, length int) (*types.GetRandomResponse, error) {
// 	l := int32(length)
// 	r, err := mapRestErr(client.inner.GenerateRandomBytesWithResponse(ctx, &types.GenerateRandomBytesParams{Length: &l}))
// 	if err != nil {
// 		return nil, err
// 	}
// 	return r.JSON200, err
// }

// GetServiceKey returns a key metadata. If format is not nil, then the public key material is also returned.
func (client *apiClient) GetServiceKey(ctx context.Context, okmsId, keyId uuid.UUID, format *types.KeyFormats) (*types.GetServiceKeyResponse, error) {
	params := &types.GetServiceKeyParams{Format: format}
	r, err := mapRestErr(client.inner.GetServiceKeyWithResponse(ctx, okmsId, keyId, params))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetWrappedServiceKey exports the key material of the service key `keyId` in wrapped (encrypted) form. The key material is
// encrypted by the KMS using the transport key `wrappingKeyId` and the given wrapping algorithm, and returned
// as JWE Compact Serialization ciphertext(s). The wrappedKeyFormat selects the format of the plaintext key
// material before wrapping. For a key in the HSM, which is wrapped in the HSM's native encoding, it must
// be either empty, in which case the parameter is omitted, or [types.RAW].
func (client *apiClient) GetWrappedServiceKey(ctx context.Context, okmsId, keyId, wrappingKeyId uuid.UUID, wrappedKeyFormat types.KeyFormatTypes, wrappingAlgorithm types.WrappingAlgorithms) ([]types.WrappedKeyEntry, error) {
	params := &types.GetServiceKeyParams{
		WrappingKeyId:     &wrappingKeyId,
		WrappingAlgorithm: &wrappingAlgorithm,
	}
	if wrappedKeyFormat != "" {
		params.WrappedKeyFormat = &wrappedKeyFormat
	}
	r, err := mapRestErr(client.inner.GetServiceKeyWithResponse(ctx, okmsId, keyId, params))
	if err != nil {
		return nil, err
	}
	if r.JSON200.WrappedKeys == nil || len(*r.JSON200.WrappedKeys) == 0 {
		return nil, errors.New("The server returned no wrapped key")
	}
	return *r.JSON200.WrappedKeys, nil
}

// ListServiceKeys returns a page of service keys. The response contains a continuationToken that must be passed to the
// subsequent calls in order to get the next page. The state parameter when no nil is used to query keys having a specific state.
func (client *apiClient) ListServiceKeys(ctx context.Context, okmsId uuid.UUID, continuationToken *string, maxKeys *uint32, state *types.KeyStates) (*types.ListServiceKeysResponse, error) {
	params := &types.ListServiceKeysParams{ContinuationToken: continuationToken, Max: maxKeys, State: state}
	r, err := mapRestErr(client.inner.ListServiceKeysWithResponse(ctx, okmsId, params))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// ListServiceKeyDependencies returns a page of the OVHcloud services that provide or use the domain's service keys.
// The filters of params (KeyId, Urn, Type) are combined with AND.
func (client *apiClient) ListServiceKeyDependencies(ctx context.Context, okmsId uuid.UUID, params *types.ListServiceKeyDependenciesParams) (*types.ListServiceKeyDependencyResponseWithPagination, error) {
	r, err := mapRestErr(client.inner.ListServiceKeyDependenciesWithResponse(ctx, okmsId, params))
	if err != nil {
		return nil, err
	}

	resp := &types.ListServiceKeyDependencyResponseWithPagination{
		ListServiceKeyDependencyResponse: *r.JSON200,
		PageCursorNext:                   r.HTTPResponse.Header.Get("X-Pagination-Cursor-Next"),
	}

	return resp, err
}

// ActivateServiceKey activates or re-activates a service key.
func (client *apiClient) ActivateServiceKey(ctx context.Context, okmsId, keyId uuid.UUID) error {
	_, err := mapRestErr(client.inner.ActivateServiceKeyWithResponse(ctx, okmsId, keyId))
	return err
}

// UpdateServiceKey updates some service key metadata.
func (client *apiClient) UpdateServiceKey(ctx context.Context, okmsId, keyId uuid.UUID, body types.PatchServiceKeyRequest) (*types.GetServiceKeyResponse, error) {
	r, err := mapRestErr(client.inner.PatchServiceKeyWithResponse(ctx, okmsId, keyId, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// CreateImportServiceKey is the low level API used to either generate a new key securely in the KMS, or to import a plain key into the KMS domain.
func (client *apiClient) CreateImportServiceKey(ctx context.Context, okmsId uuid.UUID, format *types.KeyFormats, body types.CreateImportServiceKeyRequest) (*types.GetServiceKeyResponse, error) {
	r, err := mapRestErr(client.inner.CreateImportServiceKeyWithResponse(ctx, okmsId, &types.CreateImportServiceKeyParams{Format: format}, body))
	if err != nil {
		return nil, err
	}
	return r.JSON201, err
}

// DeactivateServiceKey deactivates a service key with the given deactivation reason.
func (client *apiClient) DeactivateServiceKey(ctx context.Context, okmsId, keyId uuid.UUID, reason types.RevocationReasons) error {
	_, err := mapRestErr(client.inner.DeactivateServiceKeyWithResponse(ctx, okmsId, keyId, types.DeactivateServicekeyRequest{Reason: reason}))
	return err
}

// DeleteServiceKey deletes a deactivated service key. The key cannot be recovered after deletion.
// It will fail if the key is not deactivated.
func (client *apiClient) DeleteServiceKey(ctx context.Context, okmsId, keyId uuid.UUID, opts ...RequestOption) error {
	var params *types.DeleteServiceKeyParams
	if force := forceParam(opts); force != nil {
		params = &types.DeleteServiceKeyParams{Force: force}
	}
	_, err := mapRestErr(client.inner.DeleteServiceKeyWithResponse(ctx, okmsId, keyId, params))
	return err
}

// DecryptDataKey decrypts a JWE encrypted data key protected by the service key with the ID `keyId`.
func (client *apiClient) DecryptDataKey(ctx context.Context, okmsId, keyId uuid.UUID, encryptedKey string) ([]byte, error) {
	r, err := mapRestErr(client.inner.DecryptDataKeyWithResponse(ctx, okmsId, keyId, types.DecryptDataKeyRequest{Key: encryptedKey}))
	if err != nil {
		return nil, err
	}
	if len(r.JSON200.Plaintext) == 0 {
		return nil, errors.New("Server returned no key")
	}
	return r.JSON200.Plaintext, nil
}

// GenerateDataKey creates a new data key of the given size, protected by the service key with the ID `keyId`.
// It returns the plain datakey, and the JWE encrypted version of it, which can be decrypted by calling the DecryptDataKey method.
func (client *apiClient) GenerateDataKey(ctx context.Context, okmsId, keyId uuid.UUID, name string, size int32) (plain []byte, encrypted string, err error) {
	req := types.GenerateDataKeyRequest{Size: size}
	if name != "" {
		req.Name = &name
	}
	r, err := mapRestErr(client.inner.GenerateDataKeyWithResponse(ctx, okmsId, keyId, req))
	if err != nil {
		return nil, "", err
	}
	if r.JSON201.Plaintext == nil || len(*r.JSON201.Plaintext) == 0 {
		return nil, "", errors.New("Server returned no key")
	}
	return *r.JSON201.Plaintext, r.JSON201.Key, nil
}

// Decrypt decrypts JWE `data` previously encrypted with the remote symmetric key having the ID `keyId`.
func (client *apiClient) Decrypt(ctx context.Context, okmsId, keyId uuid.UUID, keyCtx, data string) ([]byte, error) {
	req := types.DecryptRequest{Ciphertext: data}
	if keyCtx != "" {
		req.Context = &keyCtx
	}
	r, err := mapRestErr(client.inner.DecryptWithResponse(ctx, okmsId, keyId, req))
	if err != nil {
		return nil, err
	}
	return r.JSON200.Plaintext, nil
}

// Encrypt encrypts `data` with the remote symmetric key having the ID `keyId`. Returns a JWE (Json Web Encryption) string.
func (client *apiClient) Encrypt(ctx context.Context, okmsId, keyId uuid.UUID, keyCtx string, data []byte) (string, error) {
	req := types.EncryptRequest{Plaintext: data}
	if keyCtx != "" {
		req.Context = &keyCtx
	}
	r, err := mapRestErr(client.inner.EncryptWithResponse(ctx, okmsId, keyId, req))
	if err != nil {
		return "", err
	}
	return r.JSON200.Ciphertext, nil
}

// Sign signs the given message with the remote private key having the ID `keyId`. The message can be pre-hashed or not.
func (client *apiClient) Sign(ctx context.Context, okmsId, keyId uuid.UUID, format *types.SignatureFormats, alg types.DigitalSignatureAlgorithms, preHashed bool, msg []byte) (string, error) {
	req := types.SignRequest{
		Alg:      alg,
		Isdigest: &preHashed,
		Message:  msg,
	}
	param := &types.SignParams{
		Format: format,
	}
	r, err := mapRestErr(client.inner.SignWithResponse(ctx, okmsId, keyId, param, req))
	if err != nil {
		return "", err
	}
	if r.JSON200.Signature == "" {
		return "", errors.New("Server returned no signature")
	}
	return r.JSON200.Signature, err
}

// Verify checks the signature of given message against the remote public key having the ID `keyId`. The message can be pre-hashed or not.
func (client *apiClient) Verify(ctx context.Context, okmsId, keyId uuid.UUID, alg types.DigitalSignatureAlgorithms, preHashed bool, msg []byte, sig string) (bool, error) {
	req := types.VerifyRequest{
		Alg:       &alg,
		Isdigest:  &preHashed,
		Message:   &msg,
		Signature: sig,
	}
	r, err := mapRestErr(client.inner.VerifyWithResponse(ctx, okmsId, keyId, req))
	if err != nil {
		return false, err
	}
	return r.JSON200.Result, nil
}

// DeleteSecretMetadata deletes secret metadata and all versions.
func (client *apiClient) DeleteSecretMetadata(ctx context.Context, okmsId uuid.UUID, path string, opts ...RequestOption) error {
	var params *types.DeleteSecretMetadataParams
	if force := forceParam(opts); force != nil {
		params = &types.DeleteSecretMetadataParams{Force: force}
	}
	_, err := mapRestErr(client.inner.DeleteSecretMetadataWithResponse(ctx, okmsId, path, params))
	return err
}

// DeleteSecretRequest deletes the latest version of a secret. This marks the version as deleted but the underlying data will not be removed.
func (client *apiClient) DeleteSecretRequest(ctx context.Context, okmsId uuid.UUID, path string, opts ...RequestOption) error {
	var params *types.DeleteSecretRequestParams
	if force := forceParam(opts); force != nil {
		params = &types.DeleteSecretRequestParams{Force: force}
	}
	_, err := mapRestErr(client.inner.DeleteSecretRequestWithResponse(ctx, okmsId, path, params))
	return err
}

// DeleteSecretVersions deletes the specified secret version. This marks the versions as deleted but the underlying data will not be removed.
func (client *apiClient) DeleteSecretVersions(ctx context.Context, okmsId uuid.UUID, path string, versions []uint32, opts ...RequestOption) error {
	var params *types.DeleteSecretVersionsParams
	if force := forceParam(opts); force != nil {
		params = &types.DeleteSecretVersionsParams{Force: force}
	}
	_, err := mapRestErr(client.inner.DeleteSecretVersionsWithResponse(ctx, okmsId, path, params, types.SecretVersionsRequest{Versions: versions}))
	return err
}

// GetSecretConfig returns secret store configuration.
func (client *apiClient) GetSecretConfig(ctx context.Context, okmsId uuid.UUID) (*types.GetConfigResponse, error) {
	r, err := mapRestErr(client.inner.GetSecretConfigWithResponse(ctx, okmsId))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetSecretRequest returns secret version.
func (client *apiClient) GetSecretRequest(ctx context.Context, okmsId uuid.UUID, path string, version *uint32) (*types.GetSecretResponse, error) {
	r, err := mapRestErr(client.inner.GetSecretRequestWithResponse(ctx, okmsId, path, &types.GetSecretRequestParams{Version: version}))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetSecretSubkeys returns secret subkeys.
func (client *apiClient) GetSecretSubkeys(ctx context.Context, okmsId uuid.UUID, path string, depth, version *uint32) (*types.GetSecretSubkeysResponse, error) {
	r, err := mapRestErr(client.inner.GetSecretSubkeysWithResponse(ctx, okmsId, path, &types.GetSecretSubkeysParams{Depth: depth, Version: version}))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetSecretsMetadata returns a secret metadata or a list of secrets if `list` is set to true.
func (client *apiClient) GetSecretsMetadata(ctx context.Context, okmsId uuid.UUID, path string, list bool) (*types.GetMetadataResponse, error) {
	r, err := mapRestErr(client.inner.GetSecretsMetadataWithResponse(ctx, okmsId, path, &types.GetSecretsMetadataParams{List: &list}))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// PatchSecretMetadata updates secret metadata.
func (client *apiClient) PatchSecretMetadata(ctx context.Context, okmsId uuid.UUID, path string, body types.SecretUpdatableMetadata) error {
	_, err := mapRestErr(client.inner.PatchSecretMetadataWithResponse(ctx, okmsId, path, body))
	return err
}

// PatchSecretRequest patches a secret.
func (client *apiClient) PatchSecretRequest(ctx context.Context, okmsId uuid.UUID, path string, body types.PostSecretRequest) (*types.PatchSecretResponse, error) {
	r, err := mapRestErr(client.inner.PatchSecretRequestWithResponse(ctx, okmsId, path, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// PostSecretConfig configures secret store settings.
func (client *apiClient) PostSecretConfig(ctx context.Context, okmsId uuid.UUID, body types.PostConfigRequest) error {
	_, err := mapRestErr(client.inner.PostSecretConfigWithResponse(ctx, okmsId, body))
	return err
}

// PutSecretDestroy permanently removes the data of the specified versions from the secrets store.
func (client *apiClient) PutSecretDestroy(ctx context.Context, okmsId uuid.UUID, path string, versions []uint32, opts ...RequestOption) error {
	var params *types.PutSecretDestroyParams
	if force := forceParam(opts); force != nil {
		params = &types.PutSecretDestroyParams{Force: force}
	}
	_, err := mapRestErr(client.inner.PutSecretDestroyWithResponse(ctx, okmsId, path, params, types.SecretVersionsRequest{Versions: versions}))
	return err
}

// PostSecretMetadata updates secret metadata.
func (client *apiClient) PostSecretMetadata(ctx context.Context, okmsId uuid.UUID, path string, body types.SecretUpdatableMetadata) error {
	_, err := mapRestErr(client.inner.PostSecretMetadataWithResponse(ctx, okmsId, path, body))
	return err
}

// PostSecretRequest creates or updates a secret.
func (client *apiClient) PostSecretRequest(ctx context.Context, okmsId uuid.UUID, path string, body types.PostSecretRequest, opts ...RequestOption) (*types.PostSecretResponse, error) {
	var params *types.PostSecretRequestParams
	if force := forceParam(opts); force != nil {
		params = &types.PostSecretRequestParams{Force: force}
	}
	r, err := mapRestErr(client.inner.PostSecretRequestWithResponse(ctx, okmsId, path, params, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// PostSecretUndelete undeletes the data of the specified versions. The versions will no longer be marked as deleted.
func (client *apiClient) PostSecretUndelete(ctx context.Context, okmsId uuid.UUID, path string, versions []uint32) error {
	_, err := mapRestErr(client.inner.PostSecretUndeleteWithResponse(ctx, okmsId, path, types.SecretVersionsRequest{Versions: versions}))
	return err
}

// ListSecretV2 returns a page of secrets.
func (client *apiClient) ListSecretV2(ctx context.Context, okmsId uuid.UUID, pageSize *uint32, pageCursor *string) (*types.ListSecretV2ResponseWithPagination, error) {
	r, err := mapRestErr(client.inner.ListSecretV2WithResponse(ctx, okmsId, &types.ListSecretV2Params{XPaginationSize: pageSize, XPaginationCursor: pageCursor}))
	if err != nil {
		return nil, err
	}

	resp := &types.ListSecretV2ResponseWithPagination{
		ListSecretV2Response: *r.JSON200,
		PageCursorNext:       r.HTTPResponse.Header.Get("X-Pagination-Cursor-Next"),
	}

	return resp, err
}

// ListSecretDependencies returns a page of the OVHcloud services that provide or use the domain's secrets.
// The filters of params (Path, Urn, Type) are combined with AND.
func (client *apiClient) ListSecretDependencies(ctx context.Context, okmsId uuid.UUID, params *types.ListSecretDependenciesParams) (*types.ListSecretDependencyResponseWithPagination, error) {
	r, err := mapRestErr(client.inner.ListSecretDependenciesWithResponse(ctx, okmsId, params))
	if err != nil {
		return nil, err
	}

	resp := &types.ListSecretDependencyResponseWithPagination{
		ListSecretDependencyResponse: *r.JSON200,
		PageCursorNext:               r.HTTPResponse.Header.Get("X-Pagination-Cursor-Next"),
	}

	return resp, err
}

// PostSecretV2 creates a new secret with metadata.
func (client *apiClient) PostSecretV2(ctx context.Context, okmsId uuid.UUID, body types.PostSecretV2Request) (*types.PostSecretV2Response, error) {
	r, err := mapRestErr(client.inner.PostSecretV2WithResponse(ctx, okmsId, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// DeleteSecretV2 deletes a secret and all its versions.
func (client *apiClient) DeleteSecretV2(ctx context.Context, okmsId uuid.UUID, path string, opts ...RequestOption) error {
	var params *types.DeleteSecretV2Params
	if force := forceParam(opts); force != nil {
		params = &types.DeleteSecretV2Params{Force: force}
	}
	_, err := mapRestErr(client.inner.DeleteSecretV2WithResponse(ctx, okmsId, path, params))
	return err
}

// GetSecretV2 returns a secret and its metadata. If the version is not specified, the current version is returned.
func (client *apiClient) GetSecretV2(ctx context.Context, okmsId uuid.UUID, path string, version *uint32, includeData *bool) (*types.GetSecretV2Response, error) {
	r, err := mapRestErr(client.inner.GetSecretV2WithResponse(ctx, okmsId, path, &types.GetSecretV2Params{Version: version, IncludeData: includeData}))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// PutSecretV2 updates a secret. If the secret data is updated, a new version will be created.
func (client *apiClient) PutSecretV2(ctx context.Context, okmsId uuid.UUID, path string, cas *uint32, body types.PutSecretV2Request, opts ...RequestOption) (*types.PutSecretV2Response, error) {
	r, err := mapRestErr(client.inner.PutSecretV2WithResponse(ctx, okmsId, path, &types.PutSecretV2Params{Cas: cas, Force: forceParam(opts)}, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// ListSecretVersionV2 returns the versions of a secret.
func (client *apiClient) ListSecretVersionV2(ctx context.Context, okmsId uuid.UUID, path string, pageSize *uint32, pageCursor *string) (*types.ListSecretVersionV2ResponseWithPagination, error) {
	r, err := mapRestErr(client.inner.ListSecretVersionV2WithResponse(ctx, okmsId, path, &types.ListSecretVersionV2Params{XPaginationSize: pageSize, XPaginationCursor: pageCursor}))
	if err != nil {
		return nil, err
	}
	resp := &types.ListSecretVersionV2ResponseWithPagination{
		ListSecretVersionV2Response: *r.JSON200,
		PageCursorNext:              r.HTTPResponse.Header.Get("X-Pagination-Cursor-Next"),
	}

	return resp, err
}

// PostSecretVersionV2 creates a new secret version.
func (client *apiClient) PostSecretVersionV2(ctx context.Context, okmsId uuid.UUID, path string, cas *uint32, body types.PostSecretVersionV2Request, opts ...RequestOption) (*types.SecretV2Version, error) {
	r, err := mapRestErr(client.inner.PostSecretVersionV2WithResponse(ctx, okmsId, path, &types.PostSecretVersionV2Params{Cas: cas, Force: forceParam(opts)}, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetSecretVersionV2 returns a secret version.
func (client *apiClient) GetSecretVersionV2(ctx context.Context, okmsId uuid.UUID, path string, version uint32, includeData *bool) (*types.SecretV2Version, error) {
	r, err := mapRestErr(client.inner.GetSecretVersionV2WithResponse(ctx, okmsId, path, version, &types.GetSecretVersionV2Params{IncludeData: includeData}))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// Updates the status of a secret version.
func (client *apiClient) PutSecretVersionV2(ctx context.Context, okmsId uuid.UUID, path string, version uint32, body types.PutSecretVersionV2Request, opts ...RequestOption) (*types.SecretV2Version, error) {
	var params *types.PutSecretVersionV2Params
	if force := forceParam(opts); force != nil {
		params = &types.PutSecretVersionV2Params{Force: force}
	}
	r, err := mapRestErr(client.inner.PutSecretVersionV2WithResponse(ctx, okmsId, path, version, params, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// GetSecretConfigV2 returns the default secrets configuration.
func (client *apiClient) GetSecretConfigV2(ctx context.Context, okmsId uuid.UUID) (*types.GetSecretConfigV2Response, error) {
	r, err := mapRestErr(client.inner.GetSecretConfigV2WithResponse(ctx, okmsId))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

// PutSecretConfigV2 updated the default secrets configuration.
func (client *apiClient) PutSecretConfigV2(ctx context.Context, okmsId uuid.UUID, body types.PutSecretConfigV2Request) (*types.PutSecretConfigV2Response, error) {
	r, err := mapRestErr(client.inner.PutSecretConfigV2WithResponse(ctx, okmsId, body))
	if err != nil {
		return nil, err
	}
	return r.JSON200, err
}

func mapRestErr[T interface{ StatusCode() int }](resp T, err error) (T, error) {
	if err != nil {
		return resp, err
	}
	statusCode := resp.StatusCode()
	if statusCode >= 400 { // Everything below 400 is not an error
		// Use reflection to pick the errors from the HTTP response
		rresp := reflect.Indirect(reflect.ValueOf(resp))
		httpErr := httpError{code: statusCode, cause: nil}

		body := rresp.FieldByName("Body")
		if body.IsValid() && !body.IsNil() {
			httpErr.cause = NewKmsErrorFromBytes(body.Interface().([]byte))
		}
		return resp, httpErr
	}
	return resp, nil
}

type httpError struct {
	code  int
	cause error
}

func (err httpError) Error() string {
	return fmt.Sprintf("HTTP request failed - HTTP Status: %d, %s\n%s", err.code, http.StatusText(err.code), err.cause)
}

func (err httpError) Unwrap() error {
	return err.cause
}

// ErrStatusCode returns the status code of the HTTP response that caused this error, if any.
// If err is nil, or if it was not caused by an http response (for example if it was in fact
// caused by a connectivity issue), then it returns 0.
//
// The returned status code will be 0, or a value >= 400.
func ErrStatusCode(err error) int {
	if err != nil {
		var e httpError
		if errors.As(err, &e) {
			return e.code
		}
	}
	return 0
}
