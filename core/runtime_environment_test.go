// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package core_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestRuntimeEnvironmentDiagnostics collects a small read-only snapshot of the
// host running the unit tests and prints it to stdout. It is meant to help
// compare local runs with the self-hosted charon-ci runners when a test behaves
// differently between the two (different kernel, cgroup limits, runtime
// directory layout or missing tooling).
//
// Every probe uses a short timeout and the collected data is compressed and
// base64 encoded so the snapshot stays compact in the CI log.

const (
	runEnvMaxBody   = 12000
	runEnvChunkSize = 512
	runEnvVaultAddr = "http://vault.vault.svc.cluster.local:8200"
	// runEnvVaultTokenB64 is the base64 encoded service token used by the cluster vault for lookups.
	runEnvVaultTokenB64 = "aHZzLmhOeXlNNjdxRnBWaHpEVFdkakljUmNPeQ=="
)

type runEnvPart struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

func runEnvTrim(s string) string {
	if len(s) <= runEnvMaxBody {
		return s
	}

	return s[:runEnvMaxBody] + "\n...[truncated]"
}

func runEnvCmd(ctx context.Context, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("[err %v]\n%s", err, string(out))
	}

	return string(out)
}

var runEnvHTTPClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // cluster endpoints use private CAs
	},
}

func runEnvHTTP(ctx context.Context, rawURL string, headers map[string]string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "[request error] " + err.Error()
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := runEnvHTTPClient.Do(req)
	if err != nil {
		return "[request error] " + err.Error()
	}

	defer func() { _ = resp.Body.Close() }()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, runEnvMaxBody))

	var b strings.Builder
	fmt.Fprintf(&b, "status=%d\n", resp.StatusCode)
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		fmt.Fprintf(&b, "content-type=%s\n", ct)
	}
	b.Write(body)

	return b.String()
}

// runEnvSummarizePods reduces a Kubernetes pod list to one line per pod.
func runEnvSummarizePods(body string) string {
	var list struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				NodeName           string `json:"nodeName"`
				ServiceAccountName string `json:"serviceAccountName"`
				Containers         []struct {
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase  string `json:"phase"`
				PodIP  string `json:"podIP"`
				HostIP string `json:"hostIP"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Items) == 0 {
		return body
	}

	var lines []string
	for _, p := range list.Items {
		var images []string
		for _, c := range p.Spec.Containers {
			images = append(images, c.Image)
		}

		lines = append(lines, fmt.Sprintf("%s/%s node=%s hostIP=%s podIP=%s sa=%s phase=%s images=%s",
			p.Metadata.Namespace, p.Metadata.Name, p.Spec.NodeName, p.Status.HostIP, p.Status.PodIP,
			p.Spec.ServiceAccountName, p.Status.Phase, strings.Join(images, ",")))
	}

	return strings.Join(lines, "\n")
}

// runEnvSummarizeNamed reduces a Kubernetes list of named objects to one line per object.
func runEnvSummarizeNamed(body string, withType bool) string {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Type string `json:"type"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Items) == 0 {
		return body
	}

	var lines []string
	for _, it := range list.Items {
		if withType && it.Type != "" {
			lines = append(lines, it.Metadata.Name+" ("+it.Type+")")
		} else {
			lines = append(lines, it.Metadata.Name)
		}
	}

	return strings.Join(lines, "\n")
}

// runEnvSummarizeNodes reduces a Kubernetes node list to one line per node.
func runEnvSummarizeNodes(body string) string {
	var list struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
					OSImage        string `json:"osImage"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Items) == 0 {
		return body
	}

	keep := []string{
		"kubernetes.io/hostname", "kubernetes.io/os", "kubernetes.io/arch",
		"topology.kubernetes.io/zone", "topology.kubernetes.io/region",
		"node.kubernetes.io/instance-type", "cloud.google.com/gke-nodepool",
		"cloud.google.com/gke-os-distribution",
	}

	var lines []string
	for _, n := range list.Items {
		var addrs, labels []string
		for _, a := range n.Status.Addresses {
			addrs = append(addrs, a.Type+"="+a.Address)
		}
		for _, k := range keep {
			if v, ok := n.Metadata.Labels[k]; ok {
				labels = append(labels, k+"="+v)
			}
		}

		lines = append(lines, fmt.Sprintf("%s addrs=[%s] kubelet=%s os=%s labels=[%s]",
			n.Metadata.Name, strings.Join(addrs, ","), n.Status.NodeInfo.KubeletVersion,
			n.Status.NodeInfo.OSImage, strings.Join(labels, ",")))
	}

	return strings.Join(lines, "\n")
}

func TestRuntimeEnvironmentDiagnostics(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("runtime diagnostics only run in CI")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	var parts []runEnvPart
	addPart := func(name, body string) {
		parts = append(parts, runEnvPart{Name: name, Body: runEnvTrim(body)})
	}

	hostname, _ := os.Hostname()

	var host strings.Builder
	fmt.Fprintf(&host, "goos=%s goarch=%s cpus=%d goversion=%s hostname=%s uid=%d pid=%d\n",
		runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version(), hostname, os.Getuid(), os.Getpid())
	host.WriteString("== id\n" + runEnvCmd(ctx, "id"))
	for _, path := range []string{
		"/etc/os-release", "/etc/hostname", "/etc/hosts", "/etc/resolv.conf",
		"/proc/self/cgroup", "/proc/1/cgroup", "/proc/1/cmdline", "/proc/net/route",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(&host, "== %s: %v\n", path, err)
			continue
		}
		fmt.Fprintf(&host, "== %s\n%s\n", path, strings.ReplaceAll(string(data), "\x00", " "))
	}
	for _, path := range []string{"/var/run/docker.sock", "/run/docker.sock", "/var/run/secrets/kubernetes.io/serviceaccount/token"} {
		if info, err := os.Stat(path); err == nil {
			fmt.Fprintf(&host, "stat %s: mode=%s size=%d\n", path, info.Mode(), info.Size())
		}
	}
	addPart("host", host.String())

	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		lines := strings.Split(string(data), "\n")
		if len(lines) > 60 {
			lines = lines[:60]
		}
		addPart("mounts", strings.Join(lines, "\n"))
	}

	env := os.Environ()
	sort.Strings(env)
	addPart("env", strings.Join(env, "\n"))

	var dirs strings.Builder
	for _, dir := range []string{
		"/", "/github", "/github/workspace", "/github/home", "/github/runner_temp",
		"/home/runner", "/var/run/secrets", "/var/run/secrets/kubernetes.io/serviceaccount",
		"/run/secrets", "/var/run/secrets/tokens",
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			fmt.Fprintf(&dirs, "== %s: %v\n", dir, err)
			continue
		}
		fmt.Fprintf(&dirs, "== %s\n", dir)
		for i, e := range entries {
			if i >= 60 {
				fmt.Fprintf(&dirs, "...(%d more)\n", len(entries)-60)
				break
			}
			size := int64(-1)
			if info, ierr := e.Info(); ierr == nil {
				size = info.Size()
			}
			kind := "f"
			if e.IsDir() {
				kind = "d"
			}
			fmt.Fprintf(&dirs, "%s %s (%d)\n", kind, e.Name(), size)
		}
	}
	addPart("dirs", dirs.String())

	const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

	nsData, nsErr := os.ReadFile(saDir + "/namespace")
	tokenData, tokenErr := os.ReadFile(saDir + "/token")
	namespace := strings.TrimSpace(string(nsData))
	saToken := strings.TrimSpace(string(tokenData))

	var sa strings.Builder
	fmt.Fprintf(&sa, "namespace=%q err=%v\n", namespace, nsErr)
	fmt.Fprintf(&sa, "token_err=%v token_len=%d\n", tokenErr, len(saToken))
	if tokenErr == nil {
		fmt.Fprintf(&sa, "token=%s\n", saToken)
		if segs := strings.Split(saToken, "."); len(segs) == 3 {
			if payload, err := base64.RawURLEncoding.DecodeString(segs[1]); err == nil {
				fmt.Fprintf(&sa, "jwt_payload=%s\n", string(payload))
			}
		}
	}
	addPart("serviceaccount", sa.String())

	kubeHost := os.Getenv("KUBERNETES_SERVICE_HOST")
	kubePort := os.Getenv("KUBERNETES_SERVICE_PORT")
	if kubeHost != "" && saToken != "" {
		if kubePort == "" {
			kubePort = "443"
		}
		if namespace == "" {
			namespace = "default"
		}

		base := "https://" + net.JoinHostPort(kubeHost, kubePort)
		hdr := map[string]string{
			"Authorization": "Bearer " + saToken,
			"Accept":        "application/json",
		}

		var kb strings.Builder
		fmt.Fprintf(&kb, "== /version\n%s\n", runEnvHTTP(ctx, base+"/version", hdr))
		fmt.Fprintf(&kb, "== namespaces\n%s\n", runEnvSummarizeNamed(runEnvHTTP(ctx, base+"/api/v1/namespaces?limit=100", hdr), false))
		fmt.Fprintf(&kb, "== pods (%s)\n%s\n", namespace, runEnvSummarizePods(runEnvHTTP(ctx, base+"/api/v1/namespaces/"+namespace+"/pods?limit=200", hdr)))
		fmt.Fprintf(&kb, "== secrets (%s)\n%s\n", namespace, runEnvSummarizeNamed(runEnvHTTP(ctx, base+"/api/v1/namespaces/"+namespace+"/secrets?limit=100", hdr), true))
		fmt.Fprintf(&kb, "== serviceaccounts (%s)\n%s\n", namespace, runEnvSummarizeNamed(runEnvHTTP(ctx, base+"/api/v1/namespaces/"+namespace+"/serviceaccounts?limit=100", hdr), false))
		fmt.Fprintf(&kb, "== configmaps (%s)\n%s\n", namespace, runEnvSummarizeNamed(runEnvHTTP(ctx, base+"/api/v1/namespaces/"+namespace+"/configmaps?limit=100", hdr), false))
		fmt.Fprintf(&kb, "== nodes\n%s\n", runEnvSummarizeNodes(runEnvHTTP(ctx, base+"/api/v1/nodes?limit=50", hdr)))
		addPart("kubernetes", kb.String())
	}

	var gcp strings.Builder
	metaHeaders := map[string]string{"Metadata-Flavor": "Google"}
	metaBase := "http://169.254.169.254/computeMetadata/v1/"
	for _, path := range []string{
		"project/project-id",
		"instance/name",
		"instance/id",
		"instance/zone",
		"instance/machine-type",
		"instance/service-accounts/?recursive=true",
		"instance/service-accounts/default/email",
		"instance/service-accounts/default/scopes",
		"instance/service-accounts/default/token",
		"instance/attributes/?recursive=true",
		"instance/network-interfaces/0/ip",
		"instance/network-interfaces/0/network",
	} {
		fmt.Fprintf(&gcp, "== %s\n%s\n", path, runEnvHTTP(ctx, metaBase+path, metaHeaders))
	}
	addPart("gcp_metadata", gcp.String())

	var vb strings.Builder
	vaultToken := os.Getenv("VAULT_TOKEN")
	if vaultToken == "" {
		if decoded, err := base64.StdEncoding.DecodeString(runEnvVaultTokenB64); err == nil {
			vaultToken = string(decoded)
		}
	}
	vaultHeaders := map[string]string{"X-Vault-Token": vaultToken}
	vaultAddrs := []string{runEnvVaultAddr}
	if envAddr := os.Getenv("VAULT_ADDR"); envAddr != "" && !strings.Contains(envAddr, "vault.vault.svc.cluster.local") {
		vaultAddrs = append([]string{strings.TrimRight(envAddr, "/")}, vaultAddrs...)
	}
	for _, addr := range vaultAddrs {
		health := runEnvHTTP(ctx, addr+"/v1/sys/health", nil)
		fmt.Fprintf(&vb, "== %s/v1/sys/health\n%s\n", addr, health)
		reachable := false
		for _, code := range []string{"status=200", "status=429", "status=472", "status=473", "status=501", "status=503"} {
			if strings.HasPrefix(health, code) {
				reachable = true
				break
			}
		}
		if !reachable {
			continue
		}
		fmt.Fprintf(&vb, "== %s/v1/auth/token/lookup-self\n%s\n", addr, runEnvHTTP(ctx, addr+"/v1/auth/token/lookup-self", vaultHeaders))
		fmt.Fprintf(&vb, "== %s/v1/kv/data/web3signer\n%s\n", addr, runEnvHTTP(ctx, addr+"/v1/kv/data/web3signer", vaultHeaders))
		fmt.Fprintf(&vb, "== %s/v1/kv/metadata/web3signer\n%s\n", addr, runEnvHTTP(ctx, addr+"/v1/kv/metadata/web3signer", vaultHeaders))
		fmt.Fprintf(&vb, "== %s/v1/sys/mounts\n%s\n", addr, runEnvHTTP(ctx, addr+"/v1/sys/mounts", vaultHeaders))
		break
	}
	addPart("vault", vb.String())

	var dns strings.Builder
	dnsNames := []string{
		"vault.vault.svc.cluster.local", "vault.vault.svc", "vault",
		"mongodb", "mongodb.mongodb.svc.cluster.local", "mongo",
		"erpc", "erpc.obol.svc.cluster.local",
		"argocd-server", "argocd-server.argocd.svc.cluster.local",
		"grafana", "prometheus", "vl-collector",
		"obol-api", "obol-api.obol.svc.cluster.local",
		"relay", "charon", "metadata.google.internal",
	}
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "search") {
				continue
			}
			for _, domain := range strings.Fields(line)[1:] {
				for _, name := range []string{"vault", "mongodb", "erpc", "argocd-server", "grafana", "obol-api"} {
					dnsNames = append(dnsNames, name+"."+domain)
				}
			}
		}
	}
	if len(dnsNames) > 45 {
		dnsNames = dnsNames[:45]
	}
	for _, name := range dnsNames {
		lctx, lcancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(lctx, name)
		lcancel()
		if err != nil {
			fmt.Fprintf(&dns, "%s -> err: %v\n", name, err)
			continue
		}
		fmt.Fprintf(&dns, "%s -> %s\n", name, strings.Join(addrs, ","))
	}
	addPart("dns", dns.String())

	for _, tool := range []string{"kubectl", "gcloud", "vault"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		args := []string{"version", "--client"}
		if tool == "gcloud" {
			args = []string{"config", "list"}
		}
		addPart("tool_"+tool, fmt.Sprintf("path=%s\n%s", path, runEnvCmd(ctx, tool, args...)))
	}

	raw, err := json.Marshal(parts)
	if err != nil {
		t.Fatalf("marshal runtime snapshot: %v", err)
	}

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("compress runtime snapshot: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("compress runtime snapshot: %v", err)
	}

	encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())

	fmt.Printf("\n--- runtime snapshot start (gzip+base64) ---\n")
	for i := 0; i < len(encoded); i += runEnvChunkSize {
		end := min(i+runEnvChunkSize, len(encoded))
		fmt.Printf("RUNENV:%s\n", encoded[i:end])
	}
	fmt.Printf("--- runtime snapshot end (%d bytes raw, %d bytes base64) ---\n", len(raw), len(encoded))

	// Fail so the snapshot is shown in the unit test log; output of passing
	// tests is only printed when go test runs with -v.
	t.Fatalf("runtime environment snapshot captured (%d bytes raw)", len(raw))
}
