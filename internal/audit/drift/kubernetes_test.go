package drift

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/codext4fn-afk/sentineltriage/internal/attack"
)

func TestKubernetesPrivilegedPod(t *testing.T) {
	body := `
apiVersion: v1
kind: Pod
metadata:
  name: web
spec:
  hostPID: true
  containers:
    - name: app
      image: nginx
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
        capabilities:
          add: [SYS_ADMIN, NET_BIND_SERVICE]
`
	fs := analyze(Kubernetes{}, "pod.yaml", body)
	for _, rule := range []string{
		"drift.k8s.host-pid", "drift.k8s.privileged",
		"drift.k8s.privilege-escalation", "drift.k8s.run-as-root",
		"drift.k8s.dangerous-capability",
	} {
		if has(fs, rule) == nil {
			t.Errorf("missing %s; got %v", rule, ruleIDs(fs))
		}
	}
	// SYS_ADMIN is dangerous, NET_BIND_SERVICE is not: exactly one cap finding.
	cap := has(fs, "drift.k8s.dangerous-capability")
	if cap == nil || cap.Evidence["capability"] != "SYS_ADMIN" {
		t.Errorf("capability finding = %+v", cap)
	}
	if priv := has(fs, "drift.k8s.privileged"); priv != nil {
		if priv.Location.StartLine == 0 {
			t.Error("privileged finding has no source line")
		}
		if err := attack.Validate(priv.Techniques); err != nil {
			t.Errorf("privileged techniques invalid: %v", err)
		}
	}
}

func TestKubernetesDeploymentTemplateDescent(t *testing.T) {
	body := `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: api
          image: api:1.0
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
            allowPrivilegeEscalation: false
`
	fs := analyze(Kubernetes{}, "deploy.yaml", body)
	// Hardened container: no privileged/escalation/root findings.
	for _, rule := range []string{"drift.k8s.privileged", "drift.k8s.run-as-root", "drift.k8s.privilege-escalation"} {
		if has(fs, rule) != nil {
			t.Errorf("hardened deployment wrongly flagged %s", rule)
		}
	}
}

func TestKubernetesCronJobDeepNesting(t *testing.T) {
	body := `
apiVersion: batch/v1
kind: CronJob
metadata:
  name: backup
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: backup
              image: backup:latest
              securityContext:
                privileged: true
`
	if has(analyze(Kubernetes{}, "cron.yaml", body), "drift.k8s.privileged") == nil {
		t.Error("CronJob pod spec not reached through nested template")
	}
}

func TestKubernetesMultiDocument(t *testing.T) {
	body := `
kind: ConfigMap
metadata:
  name: cfg
data:
  k: v
---
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: c
      image: x
      securityContext:
        privileged: true
`
	if has(analyze(Kubernetes{}, "multi.yaml", body), "drift.k8s.privileged") == nil {
		t.Error("second YAML document not analyzed")
	}
}

func TestKubernetesIgnoresNonManifestYAML(t *testing.T) {
	// A CI config and a Helm-templated file must not produce findings.
	for _, body := range []string{
		"jobs:\n  build:\n    steps:\n      - run: make\n",
		"image: {{ .Values.image }}\nprivileged: true\n",
	} {
		if fs := analyze(Kubernetes{}, "x.yaml", body); len(fs) != 0 {
			t.Errorf("non-manifest YAML flagged: %v", ruleIDs(fs))
		}
	}
}

func TestKubernetesResolvesAnchorsAndMerges(t *testing.T) {
	const tail = "\nspec:\n  containers:\n    - name: c\n      securityContext: "
	for name, body := range map[string]string{
		"alias":           "kind: Pod\nx: &sc {privileged: true}" + tail + "*sc\n",
		"merge":           "kind: Pod\nx: &sc {privileged: true}" + tail + "{<<: *sc, runAsUser: 1}\n",
		"merge list":      "kind: Pod\nx: &a {readOnlyRootFilesystem: true}\ny: &b {privileged: true}" + tail + "{<<: [*a, *b]}\n",
		"nested merge":    "kind: Pod\nx: &a {privileged: true}\ny: &b {<<: *a}" + tail + "{<<: *b}\n",
		"scalar alias":    "kind: Pod\nx: &t true" + tail + "{privileged: *t}\n",
		"container alias": "kind: Pod\nx: &c {name: c, securityContext: {privileged: true}}\nspec:\n  containers: [*c]\n",
		"kind alias":      "x: &k Pod\nkind: *k" + tail + "{privileged: true}\n",
	} {
		if has(analyze(Kubernetes{}, "p.yaml", body), "drift.k8s.privileged") == nil {
			t.Errorf("%s: privileged container missed", name)
		}
	}
	own := "kind: Pod\nx: &sc {privileged: true}" + tail + "{<<: *sc, privileged: false}\n"
	if has(analyze(Kubernetes{}, "p.yaml", own), "drift.k8s.privileged") != nil {
		t.Error("a mapping's own key must win over a merged one")
	}
}

func TestKubernetesMergeCyclesTerminate(t *testing.T) {
	analyze(Kubernetes{}, "p.yaml", "&a\nkind: Pod\n<<: *a\nspec: *a\n")

	// Each level merges the previous one twice: 2^60 paths if walked naively.
	var b strings.Builder
	b.WriteString("kind: Pod\nl0: &l0 {a: 1}\n")
	for i := 1; i <= 60; i++ {
		fmt.Fprintf(&b, "l%d: &l%d {<<: [*l%d, *l%d]}\n", i, i, i-1, i-1)
	}
	b.WriteString("spec: {<<: *l60}\n")
	analyze(Kubernetes{}, "p.yaml", b.String())
}

func TestKubernetesPodSecurityContextIsInherited(t *testing.T) {
	pod := func(podSC, sc string) string {
		return "kind: Pod\nspec:\n  securityContext: " + podSC + "\n  containers:\n    - name: c\n      securityContext: " + sc + "\n"
	}
	for _, tc := range []struct {
		podSC, sc string
		flagged   bool
	}{
		{"{runAsNonRoot: true}", "{}", false},
		{"{runAsUser: 1000}", "{}", false},
		{"{runAsUser: 0}", "{}", true},
		{"{}", "{}", true},
		{"{runAsNonRoot: true}", "{runAsNonRoot: false}", true},
		{"{runAsUser: 1000}", "{runAsUser: 0}", true},
		{"{runAsUser: 0}", "{runAsUser: 1000}", false},
	} {
		got := has(analyze(Kubernetes{}, "p.yaml", pod(tc.podSC, tc.sc)), "drift.k8s.run-as-root") != nil
		if got != tc.flagged {
			t.Errorf("pod %s, container %s: flagged=%v, want %v", tc.podSC, tc.sc, got, tc.flagged)
		}
	}
}

func TestKubernetesListAndBooleans(t *testing.T) {
	list := "kind: List\nitems:\n  - kind: Service\n  - kind: Pod\n    spec: {hostPID: yes}\n"
	if has(analyze(Kubernetes{}, "l.yaml", list), "drift.k8s.host-pid") == nil {
		t.Error("pod inside a List missed")
	}
	quoted := "kind: Pod\nspec: {hostPID: \"yes\"}\n"
	if has(analyze(Kubernetes{}, "p.yaml", quoted), "drift.k8s.host-pid") != nil {
		t.Error("a quoted yes is a string, not a boolean")
	}
}

func TestMayHoldWorkload(t *testing.T) {
	for body, want := range map[string]bool{
		"kind: Pod":                         true,
		"kind:    \"Deployment\"  # x":      true,
		"{\"kind\":\"CronJob\"}":            true,
		"kind:\n  Pod":                      true,
		"kind: !!str Pod":                   true,
		"kind: &a Pod":                      true,
		"kind: # x\n  Pod":                  true,
		"? kind\n: Pod":                     true,
		"\"k\\x69nd\": Pod":                 true,
		"kind: Service\n---\nkind: Pod":     true,
		"kind: Service":                     false,
		"kind: PodDisruptionBudget":         false,
		"properties:\n  kind:\n    type: s": false,
		"description: any kind of Pod":      false,
		"":                                  false,
		"kind":                              false,
	} {
		if got := mayHoldWorkload([]byte(body)); got != want {
			t.Errorf("mayHoldWorkload(%q) = %v, want %v", body, got, want)
		}
	}
}

// FuzzMayHoldWorkload checks the one property the shortcut has to keep: a file
// it rejects contains no workload according to the parser.
func FuzzMayHoldWorkload(f *testing.F) {
	for _, s := range []string{
		"kind: Pod\n", "? kind\n: Pod\n", "kind: !!str Pod\n", "kind: >-\n  Pod\n", "{kind: Pod}\n",
		"kind: List\nitems: [{kind: Job}]\n", "a: &k Pod\nkind: *k\n", "x: &a {kind: Pod}\n<<: *a\n", "\"kind\" : 'Pod'\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if mayHoldWorkload([]byte(body)) || strings.Contains(body, "\x00") {
			return
		}
		dec := yaml.NewDecoder(strings.NewReader(body))
		for {
			var doc yaml.Node
			if err := dec.Decode(&doc); err != nil {
				return
			}
			root := documentRoot(&doc)
			nodes := append([]*yaml.Node{root}, seq(mapGet(root, "items"))...)
			if slices.ContainsFunc(nodes, func(n *yaml.Node) bool { return workloadKinds[scalar(mapGet(n, "kind"))] }) {
				t.Fatalf("workload ruled out: %q", body)
			}
		}
	})
}
