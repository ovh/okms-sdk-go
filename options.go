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
	"github.com/google/uuid"
	"github.com/ovh/okms-sdk-go/internal/utils"
	"github.com/ovh/okms-sdk-go/types"
)

type ServiceKeyOption func(request *types.CreateImportServiceKeyRequest)

func WithKeyID(id uuid.UUID) ServiceKeyOption {
	return func(req *types.CreateImportServiceKeyRequest) {
		req.Id = utils.PtrTo(id.String())
	}
}

// WithExtractable sets whether the key and information about it can be extracted from the KMS.
// When set to false, the key material cannot be exported in any form (plain or wrapped).
// The default is true, and once set to false it cannot be reverted to true.
func WithExtractable(extractable bool) ServiceKeyOption {
	return func(req *types.CreateImportServiceKeyRequest) {
		req.Extractable = utils.PtrTo(extractable)
	}
}

// WithProtectionLevel sets where the key is stored and used: [types.SOFTWARE] or [types.HSM].
// When not set, the KMS defaults to software protection.
func WithProtectionLevel(level types.ProtectionLevelEnum) ServiceKeyOption {
	return func(req *types.CreateImportServiceKeyRequest) {
		req.ProtectionLevel = utils.PtrTo(level)
	}
}

// WithKeyType declares the type of the imported key. It is required for a wrapped import into the HSM,
// where the key type cannot be inferred from the key material.
func WithKeyType(keyType types.KeyTypes) ServiceKeyOption {
	return func(req *types.CreateImportServiceKeyRequest) {
		req.Type = utils.PtrTo(keyType)
	}
}

// RequestOption configures a single call of the high-level API methods that accept it.
type RequestOption = types.RequestOption

// WithForce sends force=true, so that the KMS proceeds even when OVHcloud services use the
// service key, the secret or the secret version. Their dependencies on it are removed, except
// for the services that follow a secret's current version: they keep using the secret.
// Without it, such a request is refused with OBJECT_IN_USE.
//
// It applies to the deletes and writes guarded by the KMS: [ServiceKeyApi.DeleteServiceKey],
// [SecretApiV2.DeleteSecretV2], [SecretApiV2.PutSecretV2], [SecretApiV2.PostSecretVersionV2],
// [SecretApiV2.PutSecretVersionV2], and on the Vault-compatible API (where it is a KMS
// extension) [SecretApi.PostSecretRequest], [SecretApi.DeleteSecretRequest],
// [SecretApi.DeleteSecretVersions], [SecretApi.PutSecretDestroy] and [SecretApi.DeleteSecretMetadata].
func WithForce() RequestOption {
	return func(o *types.RequestOptions) {
		o.Force = true
	}
}

// WithConsumers sends withConsumers=true on [ServiceKeyApi.ListServiceKeys], [SecretApiV2.ListSecretV2],
// [Client.ListAllServiceKeys] and [Client.ListAllSecrets], so that each listed service key or secret
// carries the OVHcloud services using it. Without it, listed objects carry their provider and
// consumer count only.
func WithConsumers() RequestOption {
	return func(o *types.RequestOptions) {
		o.WithConsumers = true
	}
}

// requestOptions applies the given options, skipping nil ones.
func requestOptions(opts []RequestOption) types.RequestOptions {
	var o types.RequestOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// trueOrNil returns a pointer to true when set, nil otherwise, so that a boolean query
// parameter is not sent at all.
func trueOrNil(set bool) *bool {
	if !set {
		return nil
	}
	return utils.PtrTo(true)
}

// forceParam returns the value of the force query parameter for the given options:
// a pointer to true with [WithForce], nil otherwise.
func forceParam(opts []RequestOption) *bool {
	return trueOrNil(requestOptions(opts).Force)
}

// withConsumersParam returns the value of the withConsumers query parameter for the given
// options: a pointer to true with [WithConsumers], nil otherwise.
func withConsumersParam(opts []RequestOption) *bool {
	return trueOrNil(requestOptions(opts).WithConsumers)
}
