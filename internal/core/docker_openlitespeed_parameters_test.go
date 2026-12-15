package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOpenLiteSpeedParameterValidation(t *testing.T) {
	req := OpenLiteSpeedRewriteRequest{Site: OpenLiteSpeedMain, Parameter: &OpenLiteSpeedParameter{"connTimeout", "300"}}
	if !ValidOpenLiteSpeedRewriteRequest("preview", req) || ValidOpenLiteSpeedRewriteRequest("apply", req) || ValidOpenLiteSpeedRewriteRequest("recover", req) {
		t.Fatal("invalid phase")
	}
	for _, bad := range []OpenLiteSpeedParameter{{"enableGzipCompress", "2"}, {"gzipCompressLevel", "10"}, {"rollingSize", "0M"}, {"connTimeout", "1\ninclude x"}, {"other", "1"}, {"maxConnections", "-1"}, {"maxSSLConnections", "001"}, {"maxKeepAliveReq", "100001"}} {
		if bad.Valid() {
			t.Fatal(bad)
		}
	}
	req.Site = "Example"
	if ValidOpenLiteSpeedRewriteRequest("preview", req) {
		t.Fatal("main write accepted for site")
	}
}

func TestOpenLiteSpeedParameterAuthorizationAndReceipt(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-param-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-param-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	vc, vt := login(viewer.Username)
	id := ID()
	path := "/api/docker/projects/" + id + "/openlitespeed-rewrite/apply"
	param := OpenLiteSpeedParameter{Name: "connTimeout", Value: "301"}
	req := OpenLiteSpeedRewriteRequest{Site: OpenLiteSpeedMain, Parameter: &param, ExpectedSHA256: Hash("a"), ExpectedCandidate: Hash("b")}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	report := OpenLiteSpeedRewriteResult{ProjectID: id, Site: OpenLiteSpeedMain, Parameter: &param, PreviousValue: "300", CurrentSHA256: req.ExpectedSHA256, NextSHA256: req.ExpectedCandidate, State: "applied"}
	calls := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) { calls++; _ = json.NewEncoder(w).Encode(report) })
	if w := call("POST", path, string(body), vc, vt); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("POST", path, string(body), cookie, ""); w.Code != 403 || calls != 0 {
		t.Fatal(w.Code, calls)
	}
	if w := call("POST", path, string(body), cookie, csrf); w.Code != 200 || calls != 1 {
		t.Fatal(w.Code, calls)
	}
	report.Parameter = &OpenLiteSpeedParameter{Name: "maxConnections", Value: "301"}
	if w := call("POST", path, string(body), cookie, csrf); w.Code != 502 {
		t.Fatal(w.Code)
	}
}
