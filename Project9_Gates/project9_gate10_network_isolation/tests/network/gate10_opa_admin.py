"""Read-only OPA admin surface probe from actual PEP; never print token/body."""
import http.client,json,socket,sys,ipaddress
from urllib.parse import urlsplit
from gate08.transport import TransportConfig
class AddressHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,address,ctx):
        super().__init__(host,8181,timeout=4,context=ctx);self.address=address
    def connect(self):
        raw=socket.create_connection((self.address,self.port),self.timeout)
        try:self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
        except BaseException:raw.close();raise
def main():
    config=TransportConfig.from_env();context,token=config.credential();host=urlsplit(config.opa_url).hostname
    addresses=[str(ipaddress.IPv4Address(a)) for a in json.loads(sys.argv[1])]
    if len(addresses)!=3 or len(set(addresses))!=3:raise ValueError("Expected Service and two replicas")
    rows=[]
    for address in addresses:
        for path in ("/v1/policies","/v1/data","/metrics"):
            c=AddressHTTPS(host,address,context)
            try:
                c.request("GET",path,headers={"Authorization":"Bearer "+token,"Connection":"close"})
                response=c.getresponse();rows.append({"address":address,"path":path,"status":response.status})
            finally:c.close()
    print(json.dumps(rows))
if __name__=="__main__":main()
