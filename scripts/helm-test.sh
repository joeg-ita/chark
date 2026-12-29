#!/bin/sh
# Checks the Helm chart: its templates with several values, the objects against the schemas of
# Kubernetes, and the configuration with chark-server itself. Uses the network the first time.
set -eu
cd "$(dirname "$0")/.."
chart=deploy/helm/chark
kube=1.34.0
tmp=$(mktemp -d)
mkdir "$tmp/schemas"
trap 'rm -rf "$tmp"' EXIT
export GOBIN="$tmp/bin"
PATH="$PATH:$GOBIN"
command -v helm >/dev/null || go install helm.sh/helm/v3/cmd/helm@v3.19.4
go install github.com/yannh/kubeconform/cmd/kubeconform@v0.7.0
go build -o "$GOBIN/" ./cmd/chark-server

app=$(sed -n 's/^appVersion: \([^ ]*\).*/\1/p' $chart/Chart.yaml)
last=$(sed -n 's/^## \([0-9][^ ]*\).*/\1/p' CHANGELOG.md | head -1)
[ "$app" = "$last" ] || { echo "helm-test: appVersion is $app, the last version is $last" >&2; exit 1; }

cat >"$tmp/full.yaml" <<-'YAML'
	replicas: 2
	persistence: {accessModes: [ReadWriteMany], storageClass: nfs}
	secretKeys: {oidcClientSecret: oidc, ldapBindPassword: ldap}
	config: {auth: {oidc: {issuer: "https://id.example.com", client_id: chark}, ldap: {url: "ldaps://ldap.example.com", bind_dn: cn=chark, user_base: dc=example}}, scan: {project_workers: 1}}
	image: {digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"}
	ingress: {enabled: true, className: nginx, tlsSecret: tls, annotations: {a: b}}
	metrics: {podMonitor: true}
	extraEnv: [{name: HTTPS_PROXY, value: "http://proxy:3128"}]
	podLabels: {team: security}
	tolerations: [{key: a, operator: Exists}]
YAML
cat >"$tmp/small.yaml" <<-'YAML'
	persistence: {enabled: false}
	secretKeys: {secretsKey: ""}
	metrics: {enabled: false}
	networkPolicy: {enabled: false}
YAML
: >"$tmp/default.yaml"
for v in default full small; do
	helm lint --quiet --strict --kube-version "$kube" $chart -f "$tmp/$v.yaml"
	helm template chark --kube-version "$kube" $chart -f "$tmp/$v.yaml" >"$tmp/$v.out.yaml"
	# "Errors" are the schemas that could not be downloaded: try again, but never for an invalid object.
	for try in 1 2 3; do
		"$GOBIN/kubeconform" -strict -ignore-missing-schemas -summary -cache "$tmp/schemas" "$tmp/$v.out.yaml" >"$tmp/summary" || true
		cat "$tmp/summary"
		grep -q "Errors: 0" "$tmp/summary" && break
		sleep $((try * 5))
	done
	grep -q "Valid: [1-9].*Invalid: 0, Errors: 0" "$tmp/summary"
	# The files of the secrets are not here: only their name is taken away.
	sed -n '/^  chark-server.yml: |/,/^---/p' "$tmp/$v.out.yaml" | sed -n 's/^    //p' | grep -v '^secrets_key_file:' >"$tmp/$v.yml"
	grep -q '^listen: :8080' "$tmp/$v.yml"
	CHARK_LDAP_BIND_PASSWORD=x "$GOBIN/chark-server" -c "$tmp/$v.yml" config validate
done
if helm template chark --kube-version "$kube" $chart --set replicas=2 >/dev/null 2>"$tmp/err"; then
	echo "helm-test: two replicas without a shared volume were accepted" >&2
	exit 1
fi
grep -q ReadWriteMany "$tmp/err"
echo "helm-test: ok"
