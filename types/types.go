package types

type ListSecretV2ResponseWithPagination struct {
	ListSecretV2Response ListSecretV2Response
	PageCursorNext       string
}

type ListSecretVersionV2ResponseWithPagination struct {
	ListSecretVersionV2Response ListSecretVersionV2Response
	PageCursorNext              string
}

// RequestOption configures a single call of the high-level API methods that accept it.
// It is declared here, and aliased as okms.RequestOption, so that the generated mocks
// can refer to it without importing the okms package. Build it with okms.WithForce or okms.WithConsumers.
type RequestOption func(*RequestOptions)

// RequestOptions holds the settings of a single call, as set by the [RequestOption]s.
type RequestOptions struct {
	// Force sends force=true on the routes guarded by the KMS against deleting or
	// changing objects that OVHcloud services use. When false, no force parameter is sent.
	Force bool
	// WithConsumers sends withConsumers=true on the service key and secret lists, so that each
	// listed object carries its consumers. When false, no withConsumers parameter is sent.
	WithConsumers bool
}
