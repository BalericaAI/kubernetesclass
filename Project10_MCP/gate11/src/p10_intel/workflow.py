"""CrewAI assigns bounded work; LangGraph alone owns workflow/review state."""
import os
# Set before framework imports. Never enable remote tracing from this lab.
for k,v in {"CREWAI_DISABLE_TELEMETRY":"true","OTEL_SDK_DISABLED":"true","CREWAI_TRACING_ENABLED":"false",
            "LANGCHAIN_TRACING_V2":"false","LANGSMITH_TRACING":"false","ANONYMIZED_TELEMETRY":"false"}.items():os.environ[k]=v
import contextlib,io,sqlite3
from pathlib import Path
from typing import TypedDict
from crewai import Agent,Task,Crew,Process,BaseLLM
from langgraph.graph import StateGraph,START,END
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import interrupt,Command
from .contracts import *
from .catalog import severity,validate_selection,options
from .ledger import Ledger
ROLES_TITLE={"certificate":"Certificate Guardian","gateway":"Gateway Telemetry Analyst","mcp":"MCP Guardian","risk":"Risk and Compliance Analyst","remediation":"Remediation Advisor"}
class ScopedLLM(BaseLLM):
    """CrewAI can call this adapter; neither arguments nor conversation become provider input."""
    def __init__(self,role,ledger,provider,prior):
        super().__init__(model="gate11-scoped-"+role,temperature=0)
        self.role=role;self.ledger=ledger;self.provider=provider;self.prior=prior
    def supports_function_calling(self):return False
    def call(self,messages,tools=None,callbacks=None,available_functions=None,**kwargs):
        a=self.ledger.complete(self.role,self.provider,self.prior)
        # CrewAI gets only the validated assessment. Provider is never exposed as a tool.
        return "Final Answer: "+a.model_dump_json()
def crew_stage(roles,ledger,provider,prior):
    agents=[];tasks=[]
    for role in roles:
        agent=Agent(role=ROLES_TITLE[role],goal="Rank bounded evidence-linked advisory options",backstory="Read-only lab security specialist. No operations.",
          llm=ScopedLLM(role,ledger,provider,prior),tools=[],allow_delegation=False,allow_code_execution=False,max_iter=1,max_retry_limit=0,max_execution_time=75,verbose=False)
        task=Task(description="Analyze your scoped evidence through the constrained provider adapter and report the structured advisory result.",expected_output="One validated advisory assessment JSON",agent=agent,tools=[])
        agents.append(agent);tasks.append(task)
    # No memory, planning, knowledge or tools. Explicit assignments are the delegation mechanism.
    # Bounded adapter ignores the framework's generated prompt, so prior raw output cannot propagate.
    try:
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            Crew(agents=agents,tasks=tasks,process=Process.sequential,verbose=False,memory=False,cache=False,
                 planning=False,share_crew=False,tracing=False).kickoff()
    except Exception:
        # Never expose raw exception/message or turn framework failure into a success.
        return [Assessment(role=r,status="framework_failure",choices=[]).model_dump(mode="json") for r in roles]
    return [(ledger.get(r) or Assessment(role=r,status="framework_failure",choices=[])).model_dump(mode="json") for r in roles]

class State(TypedDict,total=False):
    binding:str
    triage:list[dict]
    risk:list[dict]
    remediation:list[dict]
    review:str

def graph_for(spec,ledger,provider,checkpointer):
    def triage(s):return {"triage":crew_stage(ROLES[:3],ledger,provider,[])}
    def prior(s):return [{"role":a["role"],"status":a["status"],"choices":a["choices"]} for k in ("triage","risk") for a in s.get(k,[])]
    def risk(s):return {"risk":crew_stage(("risk",),ledger,provider,prior(s))}
    def remediation(s):return {"remediation":crew_stage(("remediation",),ledger,provider,prior(s))}
    def review(s):
        result=interrupt({"kind":"advisory_review","binding":spec.binding,"execution_authorized":False})
        if result not in ("acknowledge","reject"):raise ValueError("Invalid review decision")
        return {"review":result}
    def destination(s):
        return "review" if all(a["status"]=="ok" for k in ("triage","risk","remediation") for a in s[k]) else "end"
    b=StateGraph(State)
    for name,node in (("triage",triage),("risk",risk),("remediation",remediation),("review",review)):b.add_node(name,node)
    b.add_edge(START,"triage");b.add_edge("triage","risk");b.add_edge("risk","remediation")
    b.add_conditional_edges("remediation",destination,{"review":"review","end":END});b.add_edge("review",END)
    return b.compile(checkpointer=checkpointer)
def validate_report(report,spec):
    r=Report.model_validate(report)
    if (r.run_id,r.binding,r.evidence_sha256,r.source,r.source_verdict,r.provider,r.model_id,r.severity)!=(spec.run_id,spec.binding,evidence_hash(spec.evidence),spec.evidence.source,spec.evidence.source_verdict,spec.provider.provider,spec.provider.model_id,severity(spec.evidence)):raise ValueError("Report binding/independent decision mismatch")
    for a in r.assessments:
        if a.status=="ok":validate_selection(a.role,spec.evidence,ModelSelection(choices=a.choices).model_dump_json())
    return r
def execute(spec:RunSpec,directory:Path,provider,action="start"):
    directory.mkdir(parents=True,exist_ok=True)
    # One writer only; flock protects same directory even on restart (Linux deployment).
    import fcntl
    with (directory/"run.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        ledger=Ledger(directory/"calls.sqlite",spec)
        with SqliteSaver.from_conn_string(str(directory/"checkpoints.sqlite")) as saver:
            graph=graph_for(spec,ledger,provider,saver)
            cfg={"configurable":{"thread_id":spec.run_id},"recursion_limit":12}
            state=graph.get_state(cfg)
            if state.values and state.values.get("binding")!=spec.binding:raise ValueError("Checkpoint binding mismatch")
            if action=="start":
                if state.values:raise ValueError("Existing run; explicitly resume/review")
                graph.invoke({"binding":spec.binding},cfg)
            elif action=="resume":
                if not state.values or not state.next or "review" in state.next:raise ValueError("No interrupted work to resume")
                graph.invoke(None,cfg)
            elif action in ("acknowledge","reject"):
                if tuple(state.next)!=("review",):raise ValueError("No review pending")
                graph.invoke(Command(resume=action),cfg)
            else:raise ValueError("Invalid action")
            state=graph.get_state(cfg);v=state.values
            assessments=[Assessment.model_validate(a) for key in ("triage","risk","remediation") for a in v[key]]
            complete=all(a.status=="ok" for a in assessments)
            status="DEGRADED" if not complete else "AWAITING_REVIEW" if state.next else "ACKNOWLEDGED" if v.get("review")=="acknowledge" else "REJECTED"
            report=Report(run_id=spec.run_id,binding=spec.binding,evidence_sha256=evidence_hash(spec.evidence),
              source=spec.evidence.source,source_verdict=spec.evidence.source_verdict,provider=spec.provider.provider,model_id=spec.provider.model_id,
              severity=severity(spec.evidence),assessments=assessments,provider_attempts=ledger.count(),status=status)
            return validate_report(report.model_dump(mode="python"),spec)
