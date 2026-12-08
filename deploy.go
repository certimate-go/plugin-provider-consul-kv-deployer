package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Token                    string `json:"token"`
	Namespace                string `json:"namespace"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	Prefix    string `json:"prefix"`
	Domain    string `json:"domain"`
	FabioMode bool   `json:"fabioMode"`
}

type kvEntry struct {
	Verb  string
	Key   string
	Value []byte
}

type operation struct{ KV kvEntry }

func deploy(ctx context.Context, access accessConfig, config deployConfig, payload *plugin.DeployPayload) (*plugin.Result, error) {
	base, err := parseURL(access.ServerURL)
	if err != nil {
		return nil, err
	}
	prefix, err := keyPrefix(config.Prefix)
	if err != nil {
		return nil, err
	}
	pair, err := certificatePair(payload)
	if err != nil {
		return nil, err
	}
	domain, err := selectName(config.Domain, pair.Leaf)
	if err != nil {
		return nil, err
	}

	set := func(key, value string) operation {
		return operation{KV: kvEntry{Verb: "set", Key: path.Join(prefix, key), Value: []byte(value)}}
	}
	var ops []operation
	if config.FabioMode {
		ops = []operation{
			set(domain+"-cert.pem", payload.CertificatePEM),
			set(domain+"-key.pem", payload.PrivateKeyPEM),
		}
	} else {
		leaf, ca := splitChain(pair.Certificate)
		ops = []operation{
			set(domain+"/cert.pem", leaf),
			set(domain+"/cert.key", payload.PrivateKeyPEM),
			set(domain+"/chain.pem", ca),
			set(domain+"/fullchain.pem", payload.CertificatePEM),
		}
	}

	target := endpoint(base, "v1/txn")
	if access.Namespace != "" {
		query := target.Query()
		query.Set("ns", access.Namespace)
		target.RawQuery = query.Encode()
	}
	headers := http.Header{}
	if access.Token != "" {
		headers.Set("X-Consul-Token", access.Token)
	}
	client := httpClient(access.AllowInsecureConnections)
	defer client.CloseIdleConnections()
	var response struct{ Errors []jsonError }
	if err := writeJSON(ctx, client, http.MethodPut, target.String(), headers, ops, &response); err != nil {
		return nil, fmt.Errorf("Consul KV transaction: %w", err)
	}
	if len(response.Errors) > 0 {
		return nil, errors.New("Consul KV transaction was rolled back")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: "{}"}}, nil
}

type jsonError struct{ OpIndex int }
