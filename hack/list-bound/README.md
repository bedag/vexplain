# The hub's API server alone, for measuring its lists

This runs the hub API server on a kind cluster of its own, with the hub's limits and no manager, so that nothing writes
the fleet but `hack/seed`. It is how [the bound on a list](../../docs/design/list-bound.md) was measured, section 7.

Use a kind cluster and a kubeconfig of their own, never another cluster.

```bash
export KUBECONFIG=$PWD/bin/list-bound.kubeconfig
kind create cluster --name list-bound --kubeconfig "$KUBECONFIG"
docker build --target apiserver -t vexplain-apiserver:list-bound .
kind load docker-image vexplain-apiserver:list-bound --name list-bound
```

No manager issues the server's certificate here, so make one, and give its authority to both APIServices:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=vexplain-hub-apiserver \
  -addext subjectAltName=DNS:vexplain-hub-apiserver.vexplain-hub.svc -keyout tls.key -out tls.crt
kubectl apply -k config/crd
kubectl apply -k hack/list-bound
kubectl -n vexplain-hub create secret tls vexplain-hub-apiserver-tls --cert tls.crt --key tls.key
kubectl patch apiservice v1alpha1.fleet.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch --type merge \
  -p "{\"spec\":{\"caBundle\":\"$(base64 < tls.crt | tr -d '\n')\"}}"
kubectl wait --for=condition=Available --timeout=120s \
  apiservice/v1alpha1.fleet.vexplain.bedag.ch apiservice/v1beta1.fleet.vexplain.bedag.ch
```

The results' owner is the sample playbook. Fill the hub from a dump of a fleet's results, which stays outside the
repository; `hack/seed` invents every name in it:

```bash
kubectl apply -f config/samples/config_v1alpha1_playbook.yaml
go run ./hack/seed -results <results.tsv> -messages <messages.tsv> \
  -salt <a secret of your own, kept with the dump>
```

Measure as many answers at once as the server reads, 16 on the hub, each at the bound, with a restart before each run.
`memory.peak` and the `anon` line of `memory.stat` lie in the server's container's cgroup, in the node:

```bash
kubectl -n vexplain-hub rollout restart deployment/vexplain-hub-apiserver
kubectl -n vexplain-hub rollout status deployment/vexplain-hub-apiserver
for i in $(seq 16); do kubectl get --raw '/apis/fleet.vexplain.bedag.ch/v1alpha1/results?limit=2890' >/dev/null & done; wait
docker exec list-bound-control-plane sh -c 'cg=$(echo /sys/fs/cgroup/kubelet.slice/kubelet-kubepods.slice/*/*/cri-containerd-$(\
  crictl ps --label io.kubernetes.container.name=apiserver --label io.kubernetes.pod.namespace=vexplain-hub -q).scope)
  cat $cg/memory.peak; grep "^anon " $cg/memory.stat'
```
