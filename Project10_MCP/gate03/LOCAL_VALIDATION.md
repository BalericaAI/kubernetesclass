# Local verification — not live OpenBao acceptance

Seven actual unittest methods passed with Python 3.12, cryptography 50.0.0,
Pydantic 2.13.4, httpx 0.28.1. The tested in-memory fixture used local
P-384 certificates (not OpenBao-issued certificates).

- Verified two distinct intermediates and offline root chain/path-length.
- Tested encrypted private key serialization, mode 0600 and no overwrite.
- Verified exact leaf SAN/EKU/key/time/curve; rejected wrong identity,
  purpose, key, weak curve and excessive validity.
- Real TLS1.3 loopback handshake accepted correct chain; rejected missing
  client cert, unrelated issuer, wrong client EKU, wrong server hostname,
  and confirmed subsequent valid handshake.
- Checked generated exact role/ACL examples and static manifest inventory.
- Tested Gate02 evidence hash/link guard and tamper rejection.

Not performed here: running an OpenBao binary/API, Docker mirror, Pod
admission, PVC binding, initialization, unseal or live GKE/PKI issuance.
The version-specific API/manifest behavior must be tested by students
in the intended environment. No simulated PASS report was created.
