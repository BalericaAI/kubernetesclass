"""Pure teaching contract for future PEP; no HTTP or backend dispatch."""
from enum import Enum
import json

class Decision(str, Enum):
    ALLOW="allow"
    DENY="deny"
    INDETERMINATE="indeterminate"

def interpret(status,body):
    """Exactly HTTP 200 and an explicit JSON Boolean. No truthiness coercion."""
    if type(status) is not int or status!=200 or not isinstance(body,(bytes,str)) or len(body)>8192:
        return Decision.INDETERMINATE
    def unique_pairs(pairs):
        result={}
        for name,value in pairs:
            if name in result: raise ValueError("duplicate keys")
            result[name]=value
        return result
    try:
        obj=json.loads(body,object_pairs_hook=unique_pairs)
    except (ValueError,TypeError,RecursionError,UnicodeError):
        return Decision.INDETERMINATE
    if not isinstance(obj,dict) or set(obj)!={"result"} or type(obj["result"]) is not bool:
        return Decision.INDETERMINATE
    return Decision.ALLOW if obj["result"] is True else Decision.DENY
