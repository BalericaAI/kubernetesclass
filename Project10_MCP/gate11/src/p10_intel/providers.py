"""Explicit providers; no provider registry fallback or tool/function calling."""
import os,socket,ipaddress,json
from .contracts import ProviderConfig,canonical
class ProviderUnavailable(RuntimeError):pass
class MockProvider:
    def __init__(self,mode="ok"):
        self.mode=mode;self.calls=[]
    def complete(self,text):
        d=json.loads(text);self.calls.append(d["role"])
        if self.mode=="offline":raise ProviderUnavailable("fixture")
        if self.mode=="bad":return '{"choices":[{"code":"execute_command","evidence_ids":["E99"]}]}'
        # Reverse order to make selection ranking visible; no model or network called.
        return canonical({"choices":[{"code":k,"evidence_ids":v["evidence_ids"]} for k,v in list(d["allowed"].items())[::-1][:2]]}).decode()
class VertexProvider:
    def __init__(self,cfg:ProviderConfig):
        self.cfg=cfg
    def complete(self,text):
        from google import genai
        from google.genai import types
        import google.auth
        from google.auth.compute_engine import Credentials
        # Only the approved private Google API route and workload metadata credentials.
        forbidden=("GOOGLE_APPLICATION_CREDENTIALS","GOOGLE_API_KEY","GEMINI_API_KEY","GOOGLE_CLOUD_API_KEY","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","GOOGLE_GEMINI_BASE_URL","GOOGLE_VERTEX_BASE_URL","GCE_METADATA_HOST","GCE_METADATA_IP")
        if any(os.environ.get(k) for k in forbidden):raise ProviderUnavailable("Unapproved credential or proxy override")
        c=self.cfg;host="aiplatform.googleapis.com" if c.location=="global" else f"{c.location}-aiplatform.googleapis.com"
        addresses={r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
        if not addresses or not all(ipaddress.ip_address(a) in ipaddress.ip_network(c.api_cidr) for a in addresses):raise ProviderUnavailable("Unexpected API DNS")
        credentials,_=google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        if not isinstance(credentials,Credentials):raise ProviderUnavailable("Metadata ADC required")
        client=genai.Client(vertexai=True,project=c.project,location=c.location,credentials=credentials,
           http_options=types.HttpOptions(api_version="v1",base_url="https://"+host,timeout=35000,
                 retry_options=types.HttpRetryOptions(attempts=1)))
        try:
            response=client.models.generate_content(model=c.model_id,contents=text,
              config=types.GenerateContentConfig(temperature=0,max_output_tokens=512,response_mime_type="application/json",
                  automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True)))
            return response.text or ""
        finally:client.close()
class BedrockProvider:
    """Optional EKS adapter, not an active deployment or fallback."""
    def __init__(self,cfg):self.cfg=cfg
    def complete(self,text):
        import boto3
        from botocore.config import Config
        if any(os.environ.get(k) for k in ("AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY","AWS_SESSION_TOKEN","AWS_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_ENDPOINT_URL","AWS_ENDPOINT_URL_BEDROCK_RUNTIME","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy")):raise ProviderUnavailable("Unapproved credential or proxy override")
        sess=boto3.Session(region_name=self.cfg.location)
        credentials=sess.get_credentials()
        if not credentials or credentials.method not in ("assume-role-with-web-identity","container-role"):raise ProviderUnavailable("EKS workload identity required")
        client=sess.client("bedrock-runtime",config=Config(connect_timeout=8,read_timeout=35,retries={"total_max_attempts":1,"mode":"standard"}))
        r=client.converse(modelId=self.cfg.model_id,messages=[{"role":"user","content":[{"text":text}]}],
          inferenceConfig={"maxTokens":512,"temperature":0})
        return "".join(c["text"] for c in r["output"]["message"]["content"] if "text" in c)
def provider_for(cfg,mode="ok"):
    if cfg.provider=="mock":return MockProvider(mode)
    if mode!="ok":raise ValueError("Fault mode only for mock")
    if cfg.provider=="vertex":return VertexProvider(cfg)
    if cfg.provider=="bedrock":return BedrockProvider(cfg)
    raise ValueError("Unsupported provider")
