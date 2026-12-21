import asyncio
from contextlib import redirect_stdout
import io
import json
import logging
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
import unittest
import httpx
import uvicorn
from p10_mcp.backend import build_backend
from p10_mcp.client import exercise, EXPECTED_CHECKS
from p10_mcp.dispatcher import Dispatcher, DispatchError
from p10_mcp.server import build_app
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from gate02_common import Settings, groups
from validate_gate02 import records, verify_traces, safe_pod

class Integration(unittest.IsolatedAsyncioTestCase):
    async def test_real_mcp(self):
        # Three independent HTTP listeners, same production apps, no fake MCP protocol.
        sockets=[]
        for _ in range(3):
            s=socket.socket()
            s.bind(("127.0.0.1",0));s.listen(32);sockets.append(s)
        hosts=[f"127.0.0.1:{s.getsockname()[1]}" for s in sockets]
        dispatcher=Dispatcher(routes={k:f"http://{h}/operation" for k,h in zip(("falcon","lindworm"),hosts)})
        apps=[build_backend("falcon"),build_backend("lindworm"),build_app(dispatcher,[hosts[2]])]
        servers=[uvicorn.Server(uvicorn.Config(a,access_log=False,log_level="critical",lifespan="on")) for a in apps]
        for logger in ("mcp","httpx","httpcore"):logging.getLogger(logger).setLevel(logging.CRITICAL)
        capture=io.StringIO()
        with redirect_stdout(capture):
            tasks=[asyncio.create_task(s.serve(sockets=[sock])) for s,sock in zip(servers,sockets)]
            try:
                for _ in range(100):
                    if all(s.started for s in servers):break
                    await asyncio.sleep(.03)
                self.assertTrue(all(s.started for s in servers))
                result=await exercise(f"http://{hosts[2]}/mcp",network=False)
            finally:
                for s in servers:s.should_exit=True
                await asyncio.gather(*tasks)
                for sock in sockets:sock.close()
        self.assertEqual(result["scope"],"local")
        self.assertEqual(result["status"],"PASS")
        self.assertEqual(result["checks"],dict.fromkeys(EXPECTED_CHECKS-{"direct_falcon_denied","direct_lindworm_denied"},"PASS"))
        rec=records(capture.getvalue())
        m=[r for r in rec if r["event"]!="backend_operation"]
        b={k:[r for r in rec if r["event"]=="backend_operation" and r["kingdom"]==k] for k in ("falcon","lindworm")}
        self.assertTrue(verify_traces(result["traces"],m,b))
        self.assertFalse(verify_traces(result["traces"],m[:-1],b))
        rejected=next(t for t in result["traces"] if t["outcome"]=="rejected")
        self.assertFalse(verify_traces(result["traces"],m+[dict(rejected,event="tool_dispatch")],b))

    async def test_no_retry_or_redirect(self):
        for status in (307,503):
            calls=[]
            def handler(request):
                calls.append(str(request.url))
                return httpx.Response(status,headers={"Location":"http://invalid.invalid/"} if status==307 else {})
            dispatcher=Dispatcher(transport=httpx.MockTransport(handler))
            with redirect_stdout(io.StringIO()),self.assertRaises(DispatchError) as exc:
                await dispatcher.call("request_kingdom_restart",{"kingdom":"falcon","service":"worker"})
            self.assertEqual(exc.exception.code,"BACKEND_ERROR")
            self.assertEqual(calls,["http://falcon.p10-falcon.svc.cluster.local:8080/operation"])

    async def test_receipt_mismatch(self):
        def handler(request):
            req=json.loads(request.content)
            return httpx.Response(200,json={"request_id":req["request_id"],"operation":req["operation"],"kingdom":"lindworm","data":{"state":"healthy-simulation","writes":0,"restart_requests":0}})
        dispatcher=Dispatcher(transport=httpx.MockTransport(handler))
        with redirect_stdout(io.StringIO()),self.assertRaises(DispatchError):
            await dispatcher.call("get_kingdom_status",{"kingdom":"falcon"})

class ManifestTests(unittest.TestCase):
    def test_private_manifest_inventory(self):
        from copy import deepcopy
        cfg=Settings(image="example@sha256:"+"a"*64,run_id="0123456789")
        g1=SimpleNamespace(dns=SimpleNamespace(mode="pod-selector",namespace="kube-system",labels={"k8s-app":"kube-dns"}))
        m=groups(cfg,g1)
        self.assertEqual([len(v) for v in m.values()],[6,4,2,1,1,1])
        for obj in [o for values in m.values() for o in values]:
            if obj["kind"]=="Service":self.assertEqual(obj["spec"]["type"],"ClusterIP")
            elif obj["kind"] in ("Deployment","Job"):
                spec=obj["spec"]["template"]["spec"]
                self.assertFalse(spec["automountServiceAccountToken"])
                self.assertTrue(safe_pod(spec,spec))
                mutant=deepcopy(spec);mutant["containers"][0]["env"]=[{"name":"INJECTED","value":"test"}]
                self.assertFalse(safe_pod(spec,mutant))
            elif obj["kind"]=="NetworkPolicy":
                self.assertNotIn("0.0.0.0/0",json.dumps(obj))
        mcp_in=m["00-policies.json"][0]["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]
        self.assertEqual(mcp_in["p10-gate02-role"],"client")
        self.assertEqual(mcp_in["p10-gate02-run"],"0123456789")

if __name__=="__main__":unittest.main()
