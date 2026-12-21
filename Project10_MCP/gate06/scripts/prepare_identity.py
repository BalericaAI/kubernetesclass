#!/usr/bin/env python3
import argparse,os,secrets,uuid,json
from pathlib import Path
from oauth_contracts import *
def save(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"w") as f:json.dump(data,f,indent=2);f.write("\n")
def realm_and_directory():
    ids={c:str(uuid.uuid4()) for c in CLIENT_IDS}
    subs={c:str(uuid.uuid4()) for c in CLIENT_IDS}
    creds={c:secrets.token_urlsafe(48) for c in CLIENT_IDS}
    def scope(name,aud=None):
        obj={"name":name,"protocol":"openid-connect","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"false"}}
        if aud:obj["protocolMappers"]=[{"name":name,"protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
            "consentRequired":False,"config":{"included.custom.audience":aud,"access.token.claim":"true","id.token.claim":"false","introspection.token.claim":"true"}}]
        return obj
    subject_scope=scope("p10-subject")
    subject_scope["protocolMappers"]=[{"name":"subject","protocol":"openid-connect","protocolMapper":"oidc-sub-mapper",
        "consentRequired":False,"config":{"access.token.claim":"true","id.token.claim":"true","introspection.token.claim":"true"}}]
    clients=[];users=[]
    for c in CLIENT_IDS:
        enrollment=c=="p10-enroll"
        clients.append({"id":ids[c],"clientId":c,"enabled":True,"protocol":"openid-connect","publicClient":False,
            "clientAuthenticatorType":"client-secret","secret":creds[c],"serviceAccountsEnabled":True,
            "standardFlowEnabled":False,"implicitFlowEnabled":False,"directAccessGrantsEnabled":False,
            "fullScopeAllowed":False,"defaultClientScopes":["p10-subject","enrollment-audience" if enrollment else "mcp-audience"],
            "optionalClientScopes":["enrollment.request" if enrollment else SCOPE]})
        users.append({"id":subs[c],"username":"service-account-"+c,"enabled":True,"serviceAccountClientId":c})
    realm={"realm":REALM,"enabled":True,"sslRequired":"all","accessTokenLifespan":45,
           "defaultSignatureAlgorithm":"RS256","registrationAllowed":False,"resetPasswordAllowed":False,
           "clientScopes":[subject_scope,scope("mcp-audience",AUD),scope("enrollment-audience",ENROLL_AUD),scope(SCOPE),scope("enrollment.request")],
           "clients":clients,"users":users}
    directory=Directory(principals=[Principal(subject=subs["p10-agent"],client_id="p10-agent",san=CLIENT),
                                    Principal(subject=subs["p10-other"],client_id="p10-other",san=OTHER)]).checked()
    return realm,directory,creds
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",required=True);a=p.parse_args()
    out=Path(a.output);out.mkdir(mode=0o700,parents=True,exist_ok=False)
    realm,directory,creds=realm_and_directory()
    save(out/"project10-realm.json",realm);save(out/"directory.json",directory.model_dump());save(out/"clients.json",creds)
    print("Generated private realm import and client credentials plus public enrollment directory. Do not commit or print them.")
if __name__=="__main__":main()
