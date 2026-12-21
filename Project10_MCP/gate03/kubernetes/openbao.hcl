ui = false
disable_mlock = true
api_addr = "https://openbao.p10-pki.svc.cluster.local:8200"
cluster_addr = "https://openbao.p10-pki.svc.cluster.local:8201"
storage "raft" {
  path = "/openbao/data/raft"
  node_id = "p10-openbao-1"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file = "/openbao/tls/tls.crt"
  tls_key_file = "/openbao/tls/tls.key"
  tls_min_version = "tls13"
  tls_max_version = "tls13"
}
audit "file" "p10-pki-audit" {
  description = "Gate03 protected audit file"
  options {
    file_path = "/openbao/data/pki-audit.log"
    mode = "0600"
    log_raw = "false"
    hmac_accessor = "true"
  }
}
