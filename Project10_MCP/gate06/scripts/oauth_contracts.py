"""Deterministic OAuth access-token validation, separate from CA authentication."""
import json,ssl,time,hashlib,re
from pathlib import Path
import httpx,jwt
from pydantic import BaseModel, ConfigDict, Field
from cryptography.hazmat.primitives.asymmetric import rsa
KC_HOST="keycloak.p10-identity.svc.cluster.local"
KC_URL="https://"+KC_HOST+":8443"
REALM="project10"
ISSUER=KC_URL+"/realms/"+REALM
AUD="p10-mcp"
ENROLL_AUD="p10-enrollment"
SCOPE="mcp.invoke"
KC_VERSION="26.8.3"
CLIENT="agent.p10-security-testing.svc.cluster.local"
OTHER="other-agent.p10-security-testing.svc.cluster.local"
CLIENT_IDS=("p10-agent","p10-other","p10-enroll")
class Principal(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True,frozen=True)
    subject:str=Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    client_id:str
    san:str
class Directory(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    principals:list[Principal]
    def checked(self):
        if len(self.principals)!=2:raise ValueError("Directory size")
        if {(p.client_id,p.san) for p in self.principals}!={("p10-agent",CLIENT),("p10-other",OTHER)} or len({p.subject for p in self.principals})!=2:raise ValueError("Invalid enrolled directory")
        return self
class Settings(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    run_id:str=Field(pattern=r"^[a-f0-9]{10}$")
    keycloak_image:str=Field(pattern=r"^[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")
class Denied(Exception):
    def __init__(self,reason,status=401):self.reason=reason;self.status=status;super().__init__(reason)
def tls(root):
    ctx=ssl.create_default_context(cafile=str(root))
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    return ctx
def jwks_digest(data):
    canonical=dict(data,keys=sorted(data["keys"],key=lambda item:(str(item.get("kid","")),str(item.get("alg","")),str(item.get("use","")))))
    return hashlib.sha256(json.dumps(canonical,sort_keys=True,separators=(",",":")).encode()).hexdigest()
class Verifier:
    def __init__(self,jwks,directory):
        self.directory=directory.checked()
        self.keys={}
        if not isinstance(jwks,dict) or not isinstance(jwks.get("keys"),list) or not 1<=len(jwks["keys"])<=16:raise ValueError("JWKS shape")
        for item in jwks["keys"]:
            if item.get("kty")!="RSA" or item.get("use")!="sig" or item.get("alg")!="RS256":continue
            kid=item.get("kid")
            if not isinstance(kid,str) or not 1<=len(kid)<=128 or kid in self.keys:raise ValueError("JWKS kid")
            key=jwt.PyJWK.from_dict(item,algorithm="RS256").key
            if not isinstance(key,rsa.RSAPublicKey) or key.key_size<2048:raise ValueError("Weak/non-RSA signing key")
            self.keys[kid]=key
        if not self.keys:raise ValueError("No approved RS256 keys")
        self.jwks_sha256=jwks_digest(jwks)
    def claims(self,token,audience=AUD):
        if not isinstance(token,str) or len(token)>8192 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",token):raise Denied("malformed_token")
        try:
            header=jwt.get_unverified_header(token)
            if header.get("alg")!="RS256" or any(k in header for k in ("jku","x5u","jwk","crit")):raise Denied("algorithm_or_header")
            kid=header.get("kid")
            if not isinstance(kid,str) or kid not in self.keys:raise Denied("unknown_kid")
            claims=jwt.decode(token,self.keys[kid],algorithms=["RS256"],audience=audience,issuer=ISSUER,
                options={"require":["iss","aud","exp","iat","sub","azp","typ"],"verify_signature":True,"verify_exp":True,"verify_nbf":True,"verify_iat":True},leeway=0)
        except Denied:raise
        except jwt.ExpiredSignatureError:raise Denied("expired_token") from None
        except jwt.InvalidAudienceError:raise Denied("wrong_audience") from None
        except jwt.InvalidIssuerError:raise Denied("wrong_issuer") from None
        except jwt.InvalidSignatureError:raise Denied("bad_signature") from None
        except (jwt.InvalidTokenError,ValueError,TypeError,KeyError):raise Denied("invalid_token") from None
        a=claims["aud"]
        if not (a==audience or a==[audience]):raise Denied("wrong_audience")
        if (claims["typ"]!="Bearer" or type(claims["exp"]) is not int or type(claims["iat"]) is not int
            or not 0<claims["exp"]-claims["iat"]<=60 or not isinstance(claims["sub"],str) or not isinstance(claims["azp"],str)
            or ("nbf" in claims and type(claims["nbf"]) is not int) or "cnf" in claims):raise Denied("invalid_claim_contract")
        return claims
    def authorize(self,token,san):
        c=self.claims(token)
        scope=c.get("scope","")
        if not isinstance(scope,str) or SCOPE not in scope.split():raise Denied("missing_scope",403)
        principal=next((p for p in self.directory.principals if p.subject==c["sub"] and p.client_id==c["azp"]),None)
        if principal is None:raise Denied("unenrolled_subject",403)
        if principal.san!=san:raise Denied("certificate_token_mismatch",403)
        return principal
def load_verifier(public):
    p=Path(public)
    directory=Directory.model_validate_json((p/"directory.json").read_bytes())
    # Fixed trusted issuer, TLS hostname and chain validation; never fetch URL from JWT.
    with httpx.Client(verify=tls(p/"root.crt"),trust_env=False,follow_redirects=False,timeout=8) as c:
        with c.stream("GET",ISSUER+"/protocol/openid-connect/certs") as r:
            r.raise_for_status()
            body=bytearray()
            for chunk in r.iter_bytes():
                body.extend(chunk)
                if len(body)>128*1024:raise ValueError("JWKS too large")
    return Verifier(json.loads(body),directory)
