# Kubernetes render stages

This directory documents why public manifests are generated instead of shipping invented cluster addresses or static key material. The first renderer reconstructs exact Gate08 resources from prior evidence, checks fresh public leaves, writes four immutable ConfigMaps, five narrow NetworkPolicies and ordered Deployment updates. The second renderer snapshots real Service and Pod IPs after rollout, writes immutable per-namespace code/target ConfigMaps and independent probe SAs, and generates ten network Jobs and one bounded rate Job. All generated files are reviewed public JSON Kubernetes List manifests. The operator separately creates scoped Secrets from protected files. No key or token belongs in rendered folders or Git.

Do not apply a whole directory out of order. Follow README.
