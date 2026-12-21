# Gate 03 — SpeechOPS

Explain each in ordinary language first, then in engineering language.
Use your actual evidence, not a memorized answer.

| Interview question | Strong answer should explain |
|---|---|
| What is PKI? | The trust, issuance, identity, key custody and validation system; not simply generating a certificate. |
| Why is the root CA offline? | Compromise breaks downstream trust; routine signing delegated to limited intermediate CAs. |
| What crosses the offline boundary? | A public CSR and signed public certificates, never the root key or intermediate private key. |
| Why two issuing CAs? | Separate signing authority, key custody and revocation blast radius. Shared root alone does not enforce issuer identity. |
| What does pathLen=0 mean? | The issuing intermediate cannot validly create another subordinate CA under the path constraint; allowed to sign leaves. |
| What is a CSR? | Public key and requested identity, signed by its private key; ownership does not establish entitlement to any SAN. |
| Why SAN and not only CN? | Name verification uses SAN; identity and validated issuer must match the intended service/client. |
| Key Usage versus Extended Key Usage? | Permitted cryptographic actions versus purposes (serverAuth/clientAuth). Both matter. |
| Why EC P-384? | Deliberate conventional curve choice; not proof against all future attacks and not PQC. |
| Why separate listener bootstrap CA? | Protect CA admin communication before the application PKI exists; independent trust and one bounded leaf. |
| Role versus ACL policy? | Role controls cert shape/lifetime; ACL controls who can call which sign endpoint and permitted params. |
| Difference between a Bao token and certificate? | A token authorizes a Bao API operation; leaf/key authenticate a TLS peer. Revoking a token does not revoke the leaf. |
| How prove the key stayed local? | Generate on requester, send signed CSR, verify returned cert matches SPKI; inspect workflow rather than assuming secrecy from a cert. |
| How do you know wrong chain/EKU fails? | Actual success, real TLS 1.3 negative handshakes, then success again; not just reading issuer text. |
| Does five-minute key rotation replace revocation? | No; fresh keys and shorter life limit some exposure, revocation/connection lifetime/issuer outage still matter. |
| What happens if OpenBao pod restarts? | Raft PVC persists, manual unseal required. Single node is not HA; no dev mode, use approved HA deployment in production. |
| What is the difference between root CA key, root token, and unseal shares? | X.509 signing, API administration, storage barrier recovery; separate privileges and custodians. |
| How did you show root key wasn't in cluster? | Offline custody process, only listener TLS Secret mount, one issuing key per engine, inventory and reviews. Not an absolute proof of absence. |

## Whiteboard drill

Draw offline root -> client CA and infra CA -> leaf. Draw bootstrap root
separately -> OpenBao listener. Label where public and private keys live.
Explain why PKI precedes gateway deployment and how a 7-minute certificate
can be renewed with a fresh private key at 5 minutes. Explain why an
already-established TLS connection needs a bounded lifetime too.

## Interview summary

"I deployed a private PKI service in GKE. I kept the root offline and
generated separate client and infrastructure intermediates inside
OpenBao. Leaves used local keys, signed CSRs, restrictive issuance roles,
and distinct EKUs. I verified actual TLS and unauthorized issuance
behavior; I didn't confuse token revocation with certificate revocation.
The system produced evidence without exposing keys or tokens."

Use the past tense only after your live deployment and acceptance.
