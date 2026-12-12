// Appended to the pinned binary entry point in a temporary Go overlay.
// Preserve provider URLs for validation and error messages. Send requests
// through a private transport that can only reach the loopback fixture.
package main

import (
	"net/http"
	"strconv"
)

type webhookFixtureTransport struct{ port int }

func (t webhookFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = "127.0.0.1:" + strconv.Itoa(t.port)
	clone.URL.Path = "/"
	clone.URL.RawPath = ""
	clone.URL.RawQuery = ""
	clone.Host = clone.URL.Host
	transport := &http.Transport{DisableKeepAlives: true}
	return transport.RoundTrip(clone)
}
func init() {
	if os.Getenv("BB_WEBHOOK_FIXTURE_PORT") == "" {
		return
	}
	port, err := strconv.Atoi(os.Getenv("BB_WEBHOOK_FIXTURE_PORT"))
	if err != nil || port < 1 || port > 65535 {
		panic("fixture port required")
	}
	http.DefaultTransport = webhookFixtureTransport{port}
}
