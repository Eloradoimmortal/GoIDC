package goidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setupTestProvider(t *testing.T) (*Provider, *httptest.Server) {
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
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(config)
		case "/token":
			tokenResp := TokenResponse{
				AccessToken:  "test_access_token",
				TokenType:    "Bearer",
				RefreshToken: "test_refresh_token",
				ExpiresIn:    3600,
			}
			json.NewEncoder(w).Encode(tokenResp)
		case "/userinfo":
			userInfo := UserInfo{
				Subject: "user123",
				Email:   "user@example.com",
				Name:    "Test User",
			}
			json.NewEncoder(w).Encode(userInfo)
		default:
			http.NotFound(w, r)
		}
	}))

	ctx := context.Background()
	provider, err := NewProvider(ctx, server.URL)
	if err != nil {
		t.Fatalf("Failed to create provider: %v", err)
	}

	// Update the provider config to use the test server URLs
	provider.config.TokenEndpoint = server.URL + "/token"
	provider.config.UserInfoEndpoint = server.URL + "/userinfo"
	provider.config.AuthorizationEndpoint = server.URL + "/authorize"

	return provider, server
}

func TestNewClient(t *testing.T) {
	provider, server := setupTestProvider(t)
	defer server.Close()

	client := NewClient(provider, "client_id", "client_secret", "https://example.com/callback")

	if client == nil {
		t.Fatal("Client is nil")
	}

	if client.clientID != "client_id" {
		t.Errorf("Expected client ID 'client_id', got %s", client.clientID)
	}

	if client.redirectURI != "https://example.com/callback" {
		t.Errorf("Expected redirect URI 'https://example.com/callback', got %s", client.redirectURI)
	}
}

func TestGetAuthorizationURL(t *testing.T) {
	provider, server := setupTestProvider(t)
	defer server.Close()

	client := NewClient(provider, "test_client", "test_secret", "https://example.com/callback")

	authURL := client.GetAuthorizationURL("test_state", "test_nonce", []string{"openid", "profile"})

	if !strings.Contains(authURL, "client_id=test_client") {
		t.Error("Authorization URL missing client_id parameter")
	}

	if !strings.Contains(authURL, "redirect_uri=https") {
		t.Error("Authorization URL missing redirect_uri parameter")
	}

	if !strings.Contains(authURL, "state=test_state") {
		t.Error("Authorization URL missing state parameter")
	}

	if !strings.Contains(authURL, "nonce=test_nonce") {
		t.Error("Authorization URL missing nonce parameter")
	}

	if !strings.Contains(authURL, "scope=openid+profile") {
		t.Error("Authorization URL missing or incorrect scope parameter")
	}
}

func TestExchangeCode(t *testing.T) {
	provider, server := setupTestProvider(t)
	defer server.Close()

	client := NewClient(provider, "test_client", "test_secret", "https://example.com/callback")

	ctx := context.Background()
	tokenResp, err := client.ExchangeCode(ctx, "test_code")
	if err != nil {
		t.Fatalf("Failed to exchange code: %v", err)
	}

	if tokenResp.AccessToken != "test_access_token" {
		t.Errorf("Expected access token 'test_access_token', got %s", tokenResp.AccessToken)
	}

	if tokenResp.TokenType != "Bearer" {
		t.Errorf("Expected token type 'Bearer', got %s", tokenResp.TokenType)
	}
}

func TestGetUserInfo(t *testing.T) {
	provider, server := setupTestProvider(t)
	defer server.Close()

	client := NewClient(provider, "test_client", "test_secret", "https://example.com/callback")

	ctx := context.Background()
	userInfo, err := client.GetUserInfo(ctx, "test_access_token")
	if err != nil {
		t.Fatalf("Failed to get user info: %v", err)
	}

	if userInfo.Subject != "user123" {
		t.Errorf("Expected subject 'user123', got %s", userInfo.Subject)
	}

	if userInfo.Email != "user@example.com" {
		t.Errorf("Expected email 'user@example.com', got %s", userInfo.Email)
	}

	if userInfo.Name != "Test User" {
		t.Errorf("Expected name 'Test User', got %s", userInfo.Name)
	}
}

func TestRefreshToken(t *testing.T) {
	provider, server := setupTestProvider(t)
	defer server.Close()

	client := NewClient(provider, "test_client", "test_secret", "https://example.com/callback")

	ctx := context.Background()
	tokenResp, err := client.RefreshToken(ctx, "test_refresh_token")
	if err != nil {
		t.Fatalf("Failed to refresh token: %v", err)
	}

	if tokenResp.AccessToken != "test_access_token" {
		t.Errorf("Expected access token 'test_access_token', got %s", tokenResp.AccessToken)
	}
}
