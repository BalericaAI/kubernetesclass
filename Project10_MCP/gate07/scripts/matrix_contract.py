"""Expected test cases independent of policy catalog (regression oracle)."""
OPERATIONS=[
 ("get_kingdom_status","status"),("list_kingdom_services","services"),
 ("read_kingdom_data","mission"),("read_kingdom_data","cargo"),
 ("write_kingdom_data","mission"),("write_kingdom_data","cargo"),
 ("request_kingdom_restart","api"),("request_kingdom_restart","worker")]
def cases(mode):
    if mode!="matrix":
        return [("p10-agent","get_kingdom_status",{"kingdom":"falcon"},
                 {"after":"allow","unavailable":"pdp_unavailable","malformed":"pdp_invalid_response"}[mode])]
    out=[]
    for actor in ("p10-agent","p10-other"):
        for kingdom in ("falcon","lindworm"):
            for tool,target in OPERATIONS:
                args={"kingdom":kingdom}
                if tool.startswith(("read_","write_")):args["key"]=target
                if tool.startswith("write_"):args["value"]="Gate07 synthetic exercise"
                if tool.startswith("request_"):args["service"]=target
                allow=(actor=="p10-agent" and kingdom=="falcon" and (tool.startswith(("get_","list_","read_")) or (tool.startswith("write_") and target=="mission"))) or (actor=="p10-other" and kingdom=="lindworm" and (tool.startswith(("get_","list_")) or (tool.startswith("read_") and target=="cargo")))
                out.append((actor,tool,args,"allow" if allow else "default_deny"))
    return out
