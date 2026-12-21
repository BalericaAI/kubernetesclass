import json
from datetime import datetime, timezone

def emit(event, request_id, operation, kingdom, outcome, reason):
    # All callers supply validated enum values or fixed sentinel constants.
    print(json.dumps({"event":event,"request_id":request_id,"operation":operation,
                      "kingdom":kingdom,"outcome":outcome,"reason":reason,
                      "timestamp":datetime.now(timezone.utc).isoformat()}, separators=(",",":")), flush=True)
