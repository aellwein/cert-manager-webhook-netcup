package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// These tests drive the solver's legacy CCP API path through Present and
// CleanUp against an in-memory fake of the CCP JSON endpoint. Like the REST
// fake, they need no network and no credentials.

const (
	fakeCustomerNumber = 123456
	fakeCcpPassword    = "fakeCcpPassword"
	fakeCcpSession     = "fakeCcpSessionId"
)

// ccpRecord is a DNS record as it travels on the CCP JSON API.
type ccpRecord struct {
	Id           string `json:"id"`
	Hostname     string `json:"hostname"`
	Type         string `json:"type"`
	Priority     string `json:"priority"`
	Destination  string `json:"destination"`
	DeleteRecord bool   `json:"deleterecord"`
	State        string `json:"state"`
}

// ccpRequest is the subset of a CCP request that the fake reads.
type ccpRequest struct {
	Action string `json:"action"`
	Param  struct {
		CustomerNumber int    `json:"customernumber"`
		ApiKey         string `json:"apikey"`
		ApiPassword    string `json:"apipassword"`
		ApiSessionId   string `json:"apisessionid"`
		DomainName     string `json:"domainname"`
		DnsRecordSet   *struct {
			DnsRecords []ccpRecord `json:"dnsrecords"`
		} `json:"dnsrecordset"`
	} `json:"param"`
}

// fakeCCP holds one zone and answers the CCP calls the solver makes.
type fakeCCP struct {
	t       *testing.T
	apiKey  string
	zone    string
	records []ccpRecord
	nextId  int
	// updates counts updateDnsRecords calls, so tests can tell a no-op from a write.
	updates int
	server  *httptest.Server
}

// newFakeCCP starts a fake CCP endpoint that serves one zone with the given
// records. The account is fakeCustomerNumber with apiKey and fakeCcpPassword.
func newFakeCCP(t *testing.T, apiKey string, zone string, records ...ccpRecord) *fakeCCP {
	t.Helper()
	f := &fakeCCP{t: t, apiKey: apiKey, zone: zone, records: records, nextId: 1000}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeCCP) endpoint() string { return f.server.URL }

// hasTxt reports whether a TXT record with the given hostname and value exists.
func (f *fakeCCP) hasTxt(hostname, value string) bool {
	for _, r := range f.records {
		if r.Hostname == hostname && r.Type == "TXT" && r.Destination == value {
			return true
		}
	}
	return false
}

// txtCount returns how many TXT records exist for the given hostname.
func (f *fakeCCP) txtCount(hostname string) int {
	n := 0
	for _, r := range f.records {
		if r.Hostname == hostname && r.Type == "TXT" {
			n++
		}
	}
	return n
}

// hasRecordOfType reports whether any record of the given type and hostname exists.
func (f *fakeCCP) hasRecordOfType(hostname, typ string) bool {
	for _, r := range f.records {
		if r.Hostname == hostname && r.Type == typ {
			return true
		}
	}
	return false
}

func (f *fakeCCP) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		f.t.Errorf("unexpected method %s", r.Method)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req ccpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.t.Errorf("request is not JSON: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch req.Action {
	case "login":
		if req.Param.CustomerNumber != fakeCustomerNumber || req.Param.ApiKey != f.apiKey || req.Param.ApiPassword != fakeCcpPassword {
			writeCcpError(w, req.Action, 4013, "Login failed", "the customer number, key or password is wrong")
			return
		}
		writeCcpOK(w, req.Action, map[string]string{"apisessionid": fakeCcpSession})
	case "logout":
		writeCcpOK(w, req.Action, "")
	case "infoDnsRecords":
		if !f.sessionOK(req) {
			writeCcpError(w, req.Action, 4001, "Session invalid", "the session id is not known")
			return
		}
		if req.Param.DomainName != f.zone {
			writeCcpError(w, req.Action, 4003, "Domain unknown", "the domain is not in this account")
			return
		}
		if len(f.records) == 0 {
			// Netcup answers an empty zone with this code. The solver treats it as a warning.
			writeCcpError(w, req.Action, 5029, "No DNS records", "no DNS records found")
			return
		}
		writeCcpOK(w, req.Action, map[string]any{"dnsrecords": f.records})
	case "updateDnsRecords":
		if !f.sessionOK(req) {
			writeCcpError(w, req.Action, 4001, "Session invalid", "the session id is not known")
			return
		}
		if req.Param.DnsRecordSet == nil {
			writeCcpError(w, req.Action, 4004, "Missing record set", "no dnsrecordset in the request")
			return
		}
		f.updates++
		for _, change := range req.Param.DnsRecordSet.DnsRecords {
			f.apply(change)
		}
		writeCcpOK(w, req.Action, map[string]any{"dnsrecords": f.records})
	default:
		f.t.Errorf("unexpected CCP action %q", req.Action)
		writeCcpError(w, req.Action, 4000, "Unknown action", "the fake does not know this action")
	}
}

func (f *fakeCCP) sessionOK(req ccpRequest) bool {
	return req.Param.ApiSessionId == fakeCcpSession && req.Param.ApiKey == f.apiKey
}

// apply writes one record change the way the CCP API does: a record with
// deleterecord set is removed, a record with an id is updated in place, and a
// record without an id is added.
func (f *fakeCCP) apply(change ccpRecord) {
	if change.DeleteRecord {
		kept := f.records[:0]
		for _, r := range f.records {
			if change.Id != "" && r.Id == change.Id {
				continue
			}
			if change.Id == "" && r.Hostname == change.Hostname && r.Type == change.Type {
				continue
			}
			kept = append(kept, r)
		}
		f.records = kept
		return
	}
	if change.Id != "" {
		for i := range f.records {
			if f.records[i].Id == change.Id {
				f.records[i].Destination = change.Destination
				return
			}
		}
		f.t.Errorf("update for unknown record id %q", change.Id)
		return
	}
	f.nextId++
	change.Id = strconv.Itoa(f.nextId)
	change.State = "yes"
	f.records = append(f.records, change)
}

func writeCcpOK(w http.ResponseWriter, action string, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"serverrequestid": "1",
		"clientrequestid": "",
		"action":          action,
		"status":          "success",
		"statuscode":      2000,
		"shortmessage":    "ok",
		"longmessage":     "",
		"responsedata":    data,
	})
}

func writeCcpError(w http.ResponseWriter, action string, code int, short, long string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"serverrequestid": "1",
		"clientrequestid": "",
		"action":          action,
		"status":          "error",
		"statuscode":      code,
		"shortmessage":    short,
		"longmessage":     long,
		"responsedata":    "",
	})
}

// fakeLegacySolverFor returns a solver whose cluster holds a legacy secret and
// whose CCP calls go to the fake. The secret's password can be overridden to
// test a failed login.
func fakeLegacySolverFor(t *testing.T, f *fakeCCP, password string) *netcupDNSProviderSolver {
	t.Helper()
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: fakeSecretName, Namespace: "default"},
		Data: map[string][]byte{
			"customer-number": []byte("123456"),
			"api-key":         []byte(f.apiKey),
			"api-password":    []byte(password),
		},
	}
	return &netcupDNSProviderSolver{client: fake.NewClientset(sec), legacyEndpoint: f.endpoint()}
}

const legacyZone = "example.com"

// stockRecords is a zone with a record that is not part of the challenge.
func stockRecords() []ccpRecord {
	return []ccpRecord{{Id: "1", Hostname: "@", Type: "A", Destination: "192.0.2.1", State: "yes"}}
}

func TestLegacyPresentCreatesTheChallengeRecord(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone, stockRecords()...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	if err := solver.Present(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if !f.hasTxt("_acme-challenge.host", testKey) {
		t.Fatal("Present did not create the TXT record")
	}
	if !f.hasRecordOfType("@", "A") {
		t.Fatal("Present removed an unrelated record")
	}
}

func TestLegacyPresentIsIdempotent(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone, stockRecords()...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)
	ch := fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)

	if err := solver.Present(ch); err != nil {
		t.Fatalf("first Present: %v", err)
	}
	if err := solver.Present(ch); err != nil {
		t.Fatalf("second Present: %v", err)
	}
	if f.updates != 1 {
		t.Errorf("updateDnsRecords called %d times, want 1: the second Present should change nothing", f.updates)
	}
	if n := f.txtCount("_acme-challenge.host"); n != 1 {
		t.Errorf("found %d TXT records, want 1", n)
	}
}

func TestLegacyPresentReplacesAStaleChallenge(t *testing.T) {
	records := append(stockRecords(), ccpRecord{Id: "2", Hostname: "_acme-challenge.host", Type: "TXT", Destination: "stale", State: "yes"})
	f := newFakeCCP(t, legacyKey, legacyZone, records...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	if err := solver.Present(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if !f.hasTxt("_acme-challenge.host", testKey) {
		t.Fatal("Present did not replace the stale value")
	}
	if n := f.txtCount("_acme-challenge.host"); n != 1 {
		t.Errorf("found %d TXT records, want 1", n)
	}
}

func TestLegacyCleanUpRemovesTheChallengeRecord(t *testing.T) {
	records := append(stockRecords(), ccpRecord{Id: "2", Hostname: "_acme-challenge.host", Type: "TXT", Destination: testKey, State: "yes"})
	f := newFakeCCP(t, legacyKey, legacyZone, records...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	if err := solver.CleanUp(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if n := f.txtCount("_acme-challenge.host"); n != 0 {
		t.Errorf("CleanUp left %d TXT records", n)
	}
	if !f.hasRecordOfType("@", "A") {
		t.Fatal("CleanUp removed an unrelated record")
	}
}

func TestLegacyCleanUpWithoutAChallengeChangesNothing(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone, stockRecords()...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	if err := solver.CleanUp(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if f.updates != 0 {
		t.Errorf("updateDnsRecords called %d times, want 0", f.updates)
	}
}

// An empty zone answers the record listing with code 5029. That is a warning,
// not a failure: the first challenge record must still be created.
func TestLegacyEmptyZoneAcceptsTheFirstChallenge(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	if err := solver.Present(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey)); err != nil {
		t.Fatalf("Present in an empty zone: %v", err)
	}
	if !f.hasTxt("_acme-challenge.host", testKey) {
		t.Fatal("Present did not create the record in the empty zone")
	}
}

func TestLegacyLoginFailureNamesTheApi(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone, stockRecords()...)
	solver := fakeLegacySolverFor(t, f, "wrongPassword")

	err := solver.Present(fakeChallenge("_acme-challenge.host.example.com.", legacyZone, testKey))
	if err == nil {
		t.Fatal("expected a login error")
	}
	if !strings.Contains(err.Error(), "unable to login to netcup API") {
		t.Errorf("error %q should say the login failed", err)
	}
	if f.updates != 0 {
		t.Errorf("a failed login still updated records %d times", f.updates)
	}
}

func TestLegacyRejectsAnUnparsableName(t *testing.T) {
	f := newFakeCCP(t, legacyKey, legacyZone, stockRecords()...)
	solver := fakeLegacySolverFor(t, f, fakeCcpPassword)

	err := solver.Present(fakeChallenge("example.com.", legacyZone, testKey))
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if !strings.Contains(err.Error(), "unable to parse host/domain") {
		t.Errorf("error %q should say the name could not be parsed", err)
	}
}
