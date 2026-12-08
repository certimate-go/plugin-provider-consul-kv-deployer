# HashiCorp Consul KV deployer

Create Consul KV access with the agent's base URL and an ACL token that can write to the selected key prefix. Leave the token blank when the agent uses an appropriate default token. The namespace can be set for Consul Enterprise.

A deployment stores `cert.pem`, `cert.key`, `chain.pem` and `fullchain.pem` under `<prefix>/<domain>/`. Fabio mode writes `<domain>-cert.pem` and `<domain>-key.pem` under the prefix. Both layouts use one transaction so a failed write leaves the previous set intact. The domain defaults to the certificate's common name, then its first DNS or IP SAN.

[Consul transaction API](https://developer.hashicorp.com/consul/api-docs/txn) · [HashiCorp product artwork](https://github.com/hashicorp/mktg-logos)
