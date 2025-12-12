package goidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewProvider(t *testing.T) {
	// Create a mock OIDC discovery server
	config := ProviderConfig{
		Issuer:                           "https://example.com",
		AuthorizationEndpoint:            "https://example.com/authorize",
		TokenEndpoint:                    "https://example.com/token",
		UserInfoEndpoint:                 "https://example.com/userinfo",
		JwksURI:                          "https://example.com/jwks",
		ResponseTypesSupported:           []string{"code"},
		SubjectTypesSupported:            []string{"public"},
		IDTokenSigningAlgValuesSupported: []string{"RS256"},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(config)
		} else {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	provider, err := NewProvider(ctx, server.URL)
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	if provider == nil {
		t.Fatal("Provider is nil")
	}

	if provider.Config().Issuer != config.Issuer {
		t.Errorf("Expected issuer %s, got %s", config.Issuer, provider.Config().Issuer)
	}

	if provider.Config().AuthorizationEndpoint != config.AuthorizationEndpoint {
		t.Errorf("Expected authorization endpoint %s, got %s", config.AuthorizationEndpoint, provider.Config().AuthorizationEndpoint)
	}
}

func TestNewProviderFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := NewProvider(ctx, server.URL)
	if err == nil {
		t.Fatal("Expected error when provider config is not found")
	}
}

func TestProviderConfig(t *testing.T) {
	config := &ProviderConfig{
		Issuer:                "https://example.com",
		AuthorizationEndpoint: "https://example.com/authorize",
	}

	provider := &Provider{
		config: config,
	}

	if provider.Config() != config {
		t.Error("Config() did not return the expected configuration")
	}
}
