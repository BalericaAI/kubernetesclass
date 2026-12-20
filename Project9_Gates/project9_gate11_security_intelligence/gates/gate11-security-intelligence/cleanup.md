# Gate 11 cleanup and handoff

Keep Gate 10 controls, earlier workload identities, reviewed observer manifests and the PVC running for Gate 12. Preserve the original configs, all accepted evidence, and the final run ID. No deployment-wide deletion or recursive apply. Export reviewed, checksummed evidence to approved off-cluster storage, with access controls, before any resource destruction. Do not export credentials or raw log output. Store approvals separately from evidence.

If the class must pause for cost reasons, ask the instructor before scaling the exact observer Deployment to zero. Confirm the context, namespace, Deployment identity and absence of parallel changes. Keep the PVC; this suspends monitoring and does not guarantee a clean resume after log rotation. Gate 12 will need a new approved live baseline after any change. Removal of Roles/Bindings/config/PVC must be separately planned only once acceptance, retention and handoff requirements are satisfied. Deleting the PVC may delete its backing volume depending on reclaim policy. Never change Gate 10 network rules to tidy up Gate 11.

Record remaining costs (disk, registry, optional Vertex), retention destination, recovery limitations, reviewer, and whether the optional workflow was run.
