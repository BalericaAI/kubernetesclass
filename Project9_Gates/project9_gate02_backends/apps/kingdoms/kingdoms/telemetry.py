"""Log exactly the validated receipt, never raw requests, headers or keys."""
from .schemas import Receipt


def emit_receipt(receipt: Receipt) -> None:
    print(receipt.model_dump_json(), flush=True)
