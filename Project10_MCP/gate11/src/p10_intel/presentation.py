"""Offline dashboard and manual handoff; never dispatches to external systems."""
from html import escape
from pathlib import Path
from .catalog import render_assessment
def outputs(directory,report,spec):
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    h=escape
    table="".join(f"<tr><td>{h(f.id)}</td><td>{h(f.signal.replace('_',' '))}</td><td>{f.count}</td><td>{h(f.scope)}</td></tr>" for f in spec.evidence.facts)
    items=[];md=[f"# Gate11 advisory review — {report.run_id}","",f"Source: {report.source}; predecessor verdict: {report.source_verdict}",f"Workflow: {report.status}; independent severity: {report.severity}","Execution authority: NONE. Human review only.",""]
    for a in report.assessments:
        entries=render_assessment(a,spec.evidence);items.append(f"<h3>{h(a.role.title())} — {h(a.status)}</h3><ul>")
        md.append(f"## {a.role.title()} — {a.status}")
        for e in entries:
            ids=", ".join(e["evidence_ids"]);items.append(f"<li><strong>{h(e['title'])}</strong> — {h(e['owner'])} ({h(ids)})<p>{h(e['reason'])}</p></li>")
            md.append(f"- {e['title']} — {e['owner']}; {ids}: {e['reason']}")
        items.append("</ul>")
    text=f"""<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Project 10 Security Intelligence</title><style>
    body{{font:16px system-ui;margin:0;background:#101923;color:#e4edf7}} main{{max-width:1000px;margin:auto;padding:28px}} header{{border-bottom:1px solid #33475b;padding-bottom:15px}} h1{{font-size:29px;margin:8px 0}} h2{{margin-top:32px}} h3{{color:#a8d9f2}} .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}} .card{{background:#1d2c3a;padding:16px;border-radius:9px}} .card b{{display:block;font-size:22px;margin-top:5px}} table{{width:100%;border-collapse:collapse}} td,th{{padding:10px;border-bottom:1px solid #33475b;text-align:left}} li{{padding:8px}} p{{line-height:1.5}} .warning{{border-left:4px solid #f0a74d;padding:12px;background:#302a25}}
    </style><main><header><small>Project 10 / Gate 11</small><h1>Security intelligence</h1><p>Run {h(report.run_id)} · {h(report.source)} · {h(report.provider)} / {h(report.model_id)}</p></header>
    <div class="cards"><div class="card">Evidence verdict<b>{h(report.source_verdict)}</b></div><div class="card">Independent severity<b>{h(report.severity)}</b></div><div class="card">Review status<b>{h(report.status)}</b></div><div class="card">Model attempts<b>{report.provider_attempts}/5</b></div></div>
    <p class="warning">Advisory only. No execution authority. Gate10 results cover a historical test window, not current production incidents. Synthetic scenarios are TEST_ONLY.</p>
    <h2>Verified input facts</h2><table><thead><tr><th>ID</th><th>Signal</th><th>Count</th><th>Scope</th></tr></thead><tbody>{table}</tbody></table><h2>Specialist recommendations</h2>{''.join(items)}
    <footer><p>Evidence SHA256: <code>{report.evidence_sha256}</code></p><p>Review before sending to a ticketing or messaging system. No automatic submission.</p></footer></main></html>"""
    (directory/"dashboard.html").write_text(text)
    (directory/"handoff.md").write_text("\n".join(md)+"\n")
    metrics=["# TYPE p10_gate11_signal gauge"]+[f'p10_gate11_signal{{signal="{f.signal}",scope="{f.scope}"}} {f.count}' for f in spec.evidence.facts]
    metrics+=["# TYPE p10_gate11_provider_attempts gauge",f"p10_gate11_provider_attempts {report.provider_attempts}","# TYPE p10_gate11_execution_authorized gauge","p10_gate11_execution_authorized 0"]
    (directory/"metrics.prom").write_text("\n".join(metrics)+"\n")
