package goidc_test

import (
	"context"
	"fmt"
	"log"

	"github.com/Eloradoimmortal/GoIDC"
)

func Example_basicUsage() {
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
	authURL := client.GetAuthorizationURL("random-state", "random-nonce", []string{"openid", "profile", "email"})
	fmt.Println("Visit this URL to authorize:", authURL)

	// After user authorizes and returns with a code, exchange it for tokens
	// code := "authorization-code-from-callback"
	// tokens, err := client.ExchangeCode(ctx, code)
	// if err != nil {
	//     log.Fatal(err)
	// }
	//
	// fmt.Println("Access Token:", tokens.AccessToken)
	//
	// // Get user information
	// userInfo, err := client.GetUserInfo(ctx, tokens.AccessToken)
	// if err != nil {
	//     log.Fatal(err)
	// }
	//
	// fmt.Println("User:", userInfo.Email)
}
