"""Pure, synthetic business operations: no shell, file or cloud writes."""
from datetime import datetime, timezone
from uuid import UUID, uuid4

from .config import Settings
from .schemas import Operation, Receipt

MUTATIONS = frozenset({"write", "restart", "delete"})


def execute(settings: Settings, operation: Operation, trace_id: UUID) -> Receipt:
    # The only produced artifact is a receipt. Even "delete" is a no-op
    # simulation in this standalone teaching backend. Future PEP denies it.
    return Receipt(event_id=uuid4(), trace_id=trace_id, timestamp=datetime.now(timezone.utc),
                   resource=settings.resource, operation=operation,
                   backend_instance=settings.instance, simulated=operation in MUTATIONS)
