
Lab objective

Students will:

deploy a simple “hello” application
create a Service for it
expose it with Kong
test access through a route like /hello

Lab flow
Phase 1 — Deploy the application

Use a tiny echo app or hello app.

Example deployment:

Hello App: https://github.com/BalericaAI/kubernetesclass/blob/main/Project5_Kong/yaml/helloapp.yaml

Phase 2 — Create the Service

Hello Service: https://github.com/BalericaAI/kubernetesclass/blob/main/Project5_Kong/yaml/helloservice.yaml

Verify

    kubectl get pods
    kubectl get svc

Phase 3 — Install Kong

Install via Helm: 

    helm repo add kong https://charts.konghq.com
    helm repo update
    
    kubectl create namespace kong
    
    # Pin the chart version so every student gets the same Kong (chart 0.24.0 = Kong Gateway 3.9 / KIC 3.5)
    helm install kong kong/ingress -n kong --version 0.24.0

Then verify:
    kubectl get pods -n kong
    kubectl get svc -n kong

Questions:
  1) What is the controller pod?
  2) What is the proxy Service?
  3) What is the namespace separation?

Phase 4 — Expose the app through Kong with Ingress

Example Ingress:

Kong Ingress: https://github.com/BalericaAI/kubernetesclass/blob/main/Project5_Kong/yaml/kong_helloingress.yaml

How to test (works everywhere, including kind/minikube where the proxy
LoadBalancer stays <pending>):

    kubectl -n kong port-forward svc/kong-gateway-proxy 8080:80 &
    curl http://localhost:8080/hello
    curl http://localhost:8080/wrongpath

(On a cloud cluster you can use the proxy's EXTERNAL-IP instead of the port-forward.)

Expected result:

        Hello from Kong Lab 1

/wrongpath should return Kong's own 404: "no Route matched with those values".

KIC documentation explains that it processes Kubernetes resources marked for its ingress class and translates them into Kong configuration.

Question Time:

        Where is the application actually running?
        What object exposes the Pods internally?
        What object tells Kong how to route traffic?
        What happens if I request /hello?
        What happens if I request /wrongpath?

Useful Commands:

        kubectl get pods
        kubectl get svc
        kubectl get ingress
        kubectl describe ingress hello-ingress
        kubectl logs -n kong <kong-controller-pod>

Learning Points to Remember:

        the Deployment manages Pods
        the Service abstracts Pod access
        the Ingress defines external routing intent
        Kong is the gateway enforcing that routing
        clients do not talk directly to Pods

Let's make some Errors and see what happens.


Failure A — Wrong service name
Change: name: hello-service
To: name: hello-servicex

What happens? (Hint: curl /hello and note which component generates the error
and its HTTP status code.)

Failure B — Wrong target port
Change: targetPort: 5678
To: targetPort: 9999

What happens? (Hint: compare the status code with Failure A — who is reachable
and who is not?)

Failure C — Wrong path expectation
Remove the konghq.com/strip-path annotation:
  kubectl annotate ingress hello-ingress konghq.com/strip-path-

What happens? (Hint: curl still works! The echo app answers every path. Watch
where the difference shows up:
  kubectl logs deploy/hello-app --tail=5
Compare the request path the pod receives with and without strip-path.)

