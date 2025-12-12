# GoIDC

A lightweight OpenID Connect (OIDC) client library for Go.

## Features

- OpenID Connect Provider discovery
- Authorization Code Flow
- Token exchange
- UserInfo endpoint support
- Refresh token support
- Simple and easy-to-use API

## Installation

```bash
go get github.com/Eloradoimmortal/GoIDC
```

## Usage

### Basic Example

```go
package main

import (
    "context"
    "fmt"
    "log"
    
    "github.com/Eloradoimmortal/GoIDC"
)

func main() {
    ctx := context.Background()
    
    // Create a provider from the issuer URL
    provider, err := goidc.NewProvider(ctx, "https://accounts.google.com")
    if err != nil {
        log.Fatal(err)
    }
    
    // Create a client with your OAuth2 credentials
    client := goidc.NewClient(
        provider,
        "your-client-id",
        "your-client-secret",
        "https://yourapp.com/callback",
    )
    
    // Generate the authorization URL
    authURL := client.GetAuthorizationURL("random-state", "random-nonce", 
        []string{"openid", "profile", "email"})
    fmt.Println("Visit this URL to authorize:", authURL)
    
    // After user authorizes and returns with a code, exchange it for tokens
    code := "authorization-code-from-callback"
    tokens, err := client.ExchangeCode(ctx, code)
    if err != nil {
        log.Fatal(err)
    }
    
    fmt.Println("Access Token:", tokens.AccessToken)
    
    // Get user information
    userInfo, err := client.GetUserInfo(ctx, tokens.AccessToken)
    if err != nil {
        log.Fatal(err)
    }
    
    fmt.Println("User:", userInfo.Email)
}
```

### Refresh Token

```go
// Refresh an access token using a refresh token
newTokens, err := client.RefreshToken(ctx, tokens.RefreshToken)
if err != nil {
    log.Fatal(err)
}

fmt.Println("New Access Token:", newTokens.AccessToken)
```

## API Reference

### Provider

- `NewProvider(ctx context.Context, issuerURL string) (*Provider, error)` - Creates a new OIDC provider by discovering the configuration from the issuer URL
- `Config() *ProviderConfig` - Returns the provider configuration

### Client

- `NewClient(provider *Provider, clientID, clientSecret, redirectURI string) *Client` - Creates a new OIDC client
- `GetAuthorizationURL(state, nonce string, scopes []string) string` - Generates the authorization URL for the OAuth2 flow
- `ExchangeCode(ctx context.Context, code string) (*TokenResponse, error)` - Exchanges an authorization code for tokens
- `GetUserInfo(ctx context.Context, accessToken string) (*UserInfo, error)` - Fetches user information using an access token
- `RefreshToken(ctx context.Context, refreshToken string) (*TokenResponse, error)` - Refreshes an access token using a refresh token

## Testing

Run the tests with:

```bash
go test -v
```

## License

MIT License