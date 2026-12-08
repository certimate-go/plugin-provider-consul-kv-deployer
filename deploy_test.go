package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublishAtomicConsulTransaction(t *testing.T) {
	payload, leaf, ca := testPayload(t)
	for _, fabio := range []bool{false, true} {
		keys := map[string]string{"ssl/example.com/cert.pem": leaf, "ssl/example.com/chain.pem": ca,
			"ssl/example.com/fullchain.pem": payload.CertificatePEM, "ssl/example.com/cert.key": payload.PrivateKeyPEM}
		if fabio {
			keys = map[string]string{"ssl/example.com-cert.pem": payload.CertificatePEM, "ssl/example.com-key.pem": payload.PrivateKeyPEM}
		}
		var attempts int
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts++
			if r.Method != http.MethodPut || r.URL.Path != "/agent/v1/txn" || r.URL.Query().Get("ns") != "edge" ||
				r.Header.Get("X-Consul-Token") != "fixture-token" {
				t.Errorf("unexpected transaction route or authentication")
			}
			var ops []struct {
				KV struct {
					Verb, Key string
					Value     []byte
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&ops); err != nil {
				t.Error(err)
			}
			got := map[string]string{}
			for _, op := range ops {
				if op.KV.Verb != "set" {
					t.Errorf("unexpected operation %q", op.KV.Verb)
				}
				got[op.KV.Key] = string(op.KV.Value)
			}
			if !maps.Equal(keys, got) || len(ops) != len(keys) {
				t.Error("wrong certificate transaction")
			}
			if attempts == 1 {
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte("fixture-token"))
				return
			}
			w.Write([]byte("{\"Errors\":null}"))
		}))
		access := map[string]any{"serverUrl": server.URL + "/agent", "token": "fixture-token", "namespace": "edge", "allowInsecureConnections": true}
		config := map[string]any{"prefix": "ssl", "fabioMode": fabio}
		if _, err := process(t, access, config, &payload); err == nil || strings.Contains(err.Error(), "fixture-token") {
			t.Fatal("expected sanitized transaction error")
		}
		if result, err := process(t, access, config, &payload); err != nil || result == nil || result.Deploy == nil {
			t.Fatalf("retry: %v", err)
		}
		server.Close()
		if attempts != 2 {
			t.Fatalf("expected one transaction per execution, got %d", attempts)
		}
	}
}
