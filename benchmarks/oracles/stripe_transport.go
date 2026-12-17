// Overlay in the pinned server entry point. Route Stripe SDK calls to a local fixture.
package main

import (
	stripe "github.com/stripe/stripe-go/v87"
	"strconv"
)

func init() {
	raw := os.Getenv("BB_STRIPE_FIXTURE_PORT")
	if raw == "" {
		return
	}
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 {
		panic("invalid fixture port")
	}
	url := "http://127.0.0.1:" + raw
	stripe.SetBackend(stripe.APIBackend, stripe.GetBackendWithConfig(stripe.APIBackend, &stripe.BackendConfig{URL: &url}))
}
