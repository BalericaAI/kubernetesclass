"""Bounded TCP and DNS measurement code, run only in approved lab Pods."""
import socket, json, ipaddress, sys
def measure(addresses,port,attempts=2):
    if type(port) is not int or port not in (8080,8181,12000,3653) or not 1<=len(addresses)<=3 or len(set(addresses))!=len(addresses) or attempts!=2:raise ValueError("Unapproved target")
    records=[]
    for address in addresses:
        ip=str(ipaddress.IPv4Address(address))
        for _ in range(attempts):
            try:
                with socket.create_connection((ip,port),timeout=1.5):result="connected"
            except TimeoutError:result="timeout"
            except ConnectionRefusedError:result="refused"
            except OSError:result="other_error"
            records.append({"address":ip,"result":result})
    return records
if __name__=="__main__":
    print(json.dumps(measure(json.loads(sys.argv[1]),int(sys.argv[2]))))
