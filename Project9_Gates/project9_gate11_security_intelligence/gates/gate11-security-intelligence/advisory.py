"""Optional analyst workflow: sanitized counts in, bounded suggestions out. No tools/actions."""
import argparse,json,sys
from pathlib import Path
from collections import Counter
from typing import Annotated,Literal,TypedDict
from pydantic import BaseModel,ConfigDict,Field
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"apps/intelligence"));sys.path.insert(0,str(ROOT/"apps/pep"))
from gate11.store import verify_snapshot
from gate11.correlate import SEVERITY
Action=Literal["review_denied_requests","review_policy_revision","review_network_policy","check_opa_availability","check_trace_completeness","review_backend_execution","check_collector_health","review_with_human"]
class Advisory(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    next_steps:Annotated[list[Action],Field(min_length=1,max_length=4)]
    explanation:Annotated[str,Field(min_length=1,max_length=500)]
class State(TypedDict,total=False):
    signals:list[dict]
    advisory:dict
def counts(payload):
    findings=payload["findings"]
    if not isinstance(findings,list) or len(findings)>10000:raise ValueError("Unexpected finding count")
    c=Counter()
    for x in findings:
        code=x["code"];origin=x["origin"]
        if code not in SEVERITY or origin not in ("live","accepted","synthetic") or x["severity"]!=SEVERITY[code]:raise ValueError("Unexpected finding taxonomy")
        c[(origin,code)]+=1
    return [{"origin":origin,"code":code,"severity":SEVERITY[code],"count":count} for (origin,code),count in sorted(c.items())]
def default(signals):
    mapping={"policy_drift":"review_policy_revision","policy_unavailable":"check_opa_availability","network_reachable":"review_network_policy","unexpected_execution":"review_backend_execution","decision_conflict":"review_backend_execution","correlation_gap":"check_trace_completeness","collector_degraded":"check_collector_health","authorization_denied":"review_denied_requests","spoof_denied":"review_denied_requests"}
    # Prioritize live over historical/synthetic and high over lower severity.
    rank={"critical":0,"high":1,"medium":2,"info":3}
    ordered=sorted(signals,key=lambda s:({"live":0,"accepted":1,"synthetic":2}[s["origin"]],rank[s["severity"]]))
    steps=list(dict.fromkeys(mapping[s["code"]] for s in ordered if s["code"] in mapping))[:3]+["review_with_human"]
    return Advisory(next_steps=steps,explanation="Review the evidence according to provenance; historical and synthetic findings are not live incidents.")
def vertex(signals,project,location,model):
    from google import genai
    from google.genai import types
    client=genai.Client(vertexai=True,project=project,location=location,http_options=types.HttpOptions(api_version="v1",timeout=15000))
    prompt="You are a read-only analyst. Recommend human review only. Distinguish live, accepted historical, and synthetic. No commands, access changes, execution, or unsupported incident claims. Here are fixed taxonomy counts: "+json.dumps(signals,sort_keys=True)
    r=client.models.generate_content(model=model,contents=prompt,config=types.GenerateContentConfig(response_mime_type="application/json",response_schema=Advisory,max_output_tokens=512,temperature=0))
    if not r.text or len(r.text)>4096:raise ValueError("Missing or oversized advisory")
    return Advisory.model_validate_json(r.text,strict=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--snapshot",type=Path,required=True);p.add_argument("--langgraph",action="store_true");p.add_argument("--vertex",action="store_true");p.add_argument("--project");p.add_argument("--location");p.add_argument("--model");a=p.parse_args()
    try:
        if a.vertex and not all((a.project,a.location,a.model)):raise ValueError("Explicit approved project/location/model required")
        payload=verify_snapshot(a.snapshot.read_text());signals=counts(payload)
        def advise(state):
            result=vertex(state["signals"],a.project,a.location,a.model) if a.vertex else default(state["signals"])
            return {"advisory":result.model_dump()}
        if a.langgraph:
            from langgraph.graph import StateGraph,START,END
            graph=StateGraph(State);graph.add_node("advise",advise);graph.add_edge(START,"advise");graph.add_edge("advise",END)
            result=graph.compile().invoke({"signals":signals},config={"recursion_limit":4})["advisory"]
        else:result=advise({"signals":signals})["advisory"]
        print(json.dumps({"authority":"advisory_only","provider":"vertex" if a.vertex else "deterministic","signals":signals,"advisory":result},indent=2))
    except Exception:
        print("Advisory unavailable or invalid. No actions taken; deterministic findings remain available.",file=sys.stderr);return 2
    return 0
if __name__=="__main__":sys.exit(main())
