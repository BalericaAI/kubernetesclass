"""Render one persistent, private OpenBao service over the Gate 02 baseline."""
import hashlib
import json
from pathlib import Path
import sys
from pki_contracts import Settings,require

NS="p10-pki"
ROOT=Path(__file__).resolve().parents[1]
LABELS={"project":"project10","managed-by":"gate03","app":"openbao"}

def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def previous_report(path,gate,config):
    p=Path(path)
    h=digest(p)
    require(p.with_suffix(p.suffix+".sha256").read_text().split()[0]==h,"Previous evidence SHA256 mismatch")
    data=json.loads(p.read_bytes())
    require((data.get("project"),data.get("gate"),data.get("phase"),data.get("status"),data.get("config_sha256"))==
            ("Project10",gate,"live","PASS",digest(config)) and data.get("checks") and
            all(c.get("status")=="PASS" for c in data["checks"]),"Previous Gate live PASS and matching config required")
    return h,data

def guard(args,checks):
    sys.path.insert(0,str(Path(args.gate02_dir).resolve()/"scripts"))
    from gate02_common import gate01_guard,load_settings,groups
    g1,g1hash,h1,facts=gate01_guard(args.gate01_dir,args.gate01_config,args.gate01_report,checks)
    require(all(c["status"]=="PASS" for c in checks),"Gate01 preflight failed")
    h2,prev=previous_report(args.gate02_report,"02",args.gate02_config)
    require(prev.get("gate01_evidence_sha256")==h1,"Gate 02 report not linked to current Gate 01")
    previous_cfg,_=load_settings(args.gate02_config,g1)
    checks.append({"check":"gate02-evidence","status":"PASS","detail":"Previous live PASS, config, predecessor and evidence hashes verified"})
    # After Gate02 promotion, only three permanent application policy exceptions remain.
    keep={"gate02-mcp-egress","gate02-falcon-ingress","gate02-lindworm-ingress"}
    from validate_gate01 import baseline,ok,kget,report_check,cmd_json
    manifest=groups(previous_cfg,g1)
    baseline(g1,checks,{"00-setup.json":[x for x in manifest["00-policies.json"] if x["metadata"]["name"] in keep]},live=True)
    for items in (manifest["01-backends.json"],manifest["02-mcp.json"]):
        for item in items:
            if item["kind"]!="Deployment":continue
            ns=item["metadata"]["namespace"];name=item["metadata"]["name"]
            def check(ns=ns,name=name):
                a=kget(g1,"deployment",name,ns)
                return (a["status"].get("readyReplicas")==1 and a["spec"]["template"]["spec"]["containers"][0]["image"]==previous_cfg.image,
                        "Gate 02 private application remains ready and pinned")
            report_check(checks,"prior-"+name,check)
    cfg=Settings.model_validate_json(Path(args.config).read_bytes())
    prefix=f"{g1.artifact_location}-docker.pkg.dev/{g1.project}/{g1.artifact_repository}/"
    require(cfg.image.startswith(prefix),"Use approved Gate01 repository digest")
    if ok(checks):
        report_check(checks,"openbao-image",lambda:(bool(cmd_json(["gcloud","artifacts","docker","images","describe",cfg.image,"--project",g1.project,"--format=json"])),
              "Exact OpenBao image digest in approved registry; provenance reviewed separately"))
        report_check(checks,"storage-class",lambda:(kget(g1,"storageclass",cfg.storage_class).get("provisioner")=="pd.csi.storage.gke.io",
              "GKE Persistent Disk CSI StorageClass"))
    return g1,cfg,{"gate01_evidence_sha256":h1,"gate02_evidence_sha256":h2,"gate01_config_sha256":g1hash,**facts}

def metadata(name):return {"name":name,"namespace":NS,"labels":LABELS.copy()}
def objects(cfg):
    config={"apiVersion":"v1","kind":"ConfigMap","metadata":metadata("openbao-config"),"data":{"openbao.hcl":(ROOT/"kubernetes/openbao.hcl").read_text()}}
    pvc={"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":metadata("openbao-data"),"spec":{"accessModes":["ReadWriteOnce"],"storageClassName":cfg.storage_class,"resources":{"requests":{"storage":"10Gi"}}}}
    svc={"apiVersion":"v1","kind":"Service","metadata":metadata("openbao"),"spec":{"type":"ClusterIP","selector":LABELS,"ports":[{"name":"https","port":8200,"targetPort":8200,"protocol":"TCP"}]}}
    container={"name":"openbao","image":cfg.image,"imagePullPolicy":"IfNotPresent",
        "command":["/usr/bin/bao"],"args":["server","-config=/openbao/config/openbao.hcl"],
        "ports":[{"name":"https","containerPort":8200,"protocol":"TCP"}],
        "env":[{"name":"HOME","value":"/tmp"}],
        "resources":{"requests":{"cpu":"250m","memory":"256Mi"},"limits":{"cpu":"500m","memory":"512Mi"}},
        "securityContext":{"runAsNonRoot":True,"runAsUser":10001,"runAsGroup":10001,"allowPrivilegeEscalation":False,
         "readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}},
        "volumeMounts":[{"name":"config","mountPath":"/openbao/config","readOnly":True},
                        {"name":"tls","mountPath":"/openbao/tls","readOnly":True},
                        {"name":"data","mountPath":"/openbao/data"},{"name":"tmp","mountPath":"/tmp"}],
        # Do not restart a healthy sealed server; operator must be able to initialize and unseal.
        "readinessProbe":{"httpGet":{"path":"/v1/sys/health","port":8200,"scheme":"HTTPS"},"periodSeconds":5}}
    pod={"serviceAccountName":"pki-sa","automountServiceAccountToken":False,"enableServiceLinks":False,
         "securityContext":{"seccompProfile":{"type":"RuntimeDefault"},"fsGroup":10001,
                             "fsGroupChangePolicy":"OnRootMismatch"},
         "containers":[container],
         "volumes":[{"name":"config","configMap":{"name":"openbao-config"}},
                    {"name":"tls","secret":{"secretName":"openbao-listener-tls","defaultMode":288}},
                    {"name":"data","persistentVolumeClaim":{"claimName":"openbao-data"}},
                    {"name":"tmp","emptyDir":{"sizeLimit":"32Mi"}}]}
    dep={"apiVersion":"apps/v1","kind":"Deployment","metadata":metadata("openbao"),"spec":{
        "replicas":1,"strategy":{"type":"Recreate"},"selector":{"matchLabels":LABELS},
        "template":{"metadata":{"labels":LABELS},"spec":pod}}}
    return {"00-storage-config.json":[config,pvc],"01-service.json":[svc],"02-openbao.json":[dep]}

def add_args(parser):
    for n in ("gate01-dir","gate01-config","gate01-report","gate02-dir","gate02-config","gate02-report","config"):
        parser.add_argument("--"+n,required=True)

def render(manifest,directory):
    d=Path(directory);d.mkdir(parents=True,exist_ok=False)
    for n,items in manifest.items():(d/n).write_text(json.dumps({"apiVersion":"v1","kind":"List","items":items},indent=2)+"\n")
