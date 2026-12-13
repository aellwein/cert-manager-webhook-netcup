package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	netcuprest "github.com/aellwein/netcup-dns-api/pkg/rest/v1"
	netcup "github.com/aellwein/netcup-dns-api/pkg/v1"
)

// fuzzResponseServer answers every request with the given body, so a fuzzed
// input is what the netcup client parses. It never leaves the local machine.
func fuzzResponseServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// FuzzNetcupRestResponse feeds arbitrary bodies to the REST API client's
// response decoding. The check is that decoding never panics; malformed
// input must come back as an error.
func FuzzNetcupRestResponse(f *testing.F) {
	f.Add([]byte(`{"success":true,"result":[{"id":1,"name":"example.com"}],"meta":{"totalCount":1}}`))
	f.Add([]byte(`{"success":true,"result":[]}`))
	f.Add([]byte(`{"success":false,"errors":[{"code":"4001","message":"not found"}]}`))
	f.Add([]byte(`{"success":true,"result":null}`))
	f.Add([]byte(`<html>502 Bad Gateway</html>`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, body []byte) {
		srv := fuzzResponseServer(t, body)
		client := netcuprest.NewClient("test-key", &netcuprest.ClientOptions{Endpoint: srv.URL})
		_, _, _ = client.ListDomains(context.Background(), nil)
	})
}

// FuzzNetcupLegacyResponse feeds arbitrary bodies to the legacy CCP API
// client's response decoding, through the login call.
func FuzzNetcupLegacyResponse(f *testing.F) {
	f.Add([]byte(`{"serverrequestid":"1","clientrequestid":"","action":"login","status":"success","statuscode":2000,"shortmessage":"Login successful","longmessage":"","responsedata":{"apisessionid":"abc"}}`))
	f.Add([]byte(`{"action":"login","status":"error","statuscode":4013,"shortmessage":"Login failed","longmessage":"invalid password","responsedata":""}`))
	f.Add([]byte(`{"status":"success","responsedata":null}`))
	f.Add([]byte(`{"status":"success","responsedata":[1,2,3]}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, body []byte) {
		srv := fuzzResponseServer(t, body)
		client := netcup.NewNetcupDnsClientWithOptions(1, "test-key", "test-password", &netcup.NetcupDnsClientOptions{
			ApiEndpoint: srv.URL,
		})
		_, _ = client.Login()
	})
}
