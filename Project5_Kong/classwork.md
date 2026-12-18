Point to Remember: “Kong gives a central place to manage inbound traffic, path routing, and later security policies. 
It separates application logic from traffic control.”



1. Diagram

Make A simple traffic-flow diagram:

2. Change YAML
    Deployment
    Service
    Ingress


3. Test evidence
    kubectl get output
    curl success output
    one failure case and explanation


4. Reflection: Why would an organization want Kong in front of services instead of exposing each app directly?

5. Add.....

/hello
/weather
/status

all through Kong.

(Instructor answer key: yaml/kong_multiroutes.yaml — one Ingress, three paths,
each routed to its own Service.)

