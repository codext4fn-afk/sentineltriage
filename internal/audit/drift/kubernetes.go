package drift

import (
	"bytes"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codext4fn-afk/sentineltriage/internal/audit/afind"
	"github.com/codext4fn-afk/sentineltriage/internal/audit/walker"
	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

// Kubernetes analyzes Kubernetes manifests for privilege and isolation
// weaknesses. It parses YAML into nodes rather than typed structs so that
// every finding can cite the exact source line, which is what makes the SARIF
// output actionable in a pull-request review.
type Kubernetes struct{}

// Name implements audit.Analyzer.
func (Kubernetes) Name() string { return "drift.kubernetes" }

// workloadKinds carry a pod template this analyzer understands.
var workloadKinds = map[string]bool{
	"Pod": true, "Deployment": true, "StatefulSet": true, "DaemonSet": true,
	"ReplicaSet": true, "Job": true, "CronJob": true, "ReplicationController": true,
}

// Applies matches .yaml/.yml files. Content is confirmed to be a Kubernetes
// object inside Analyze, since YAML is used for much more than manifests.
func (Kubernetes) Applies(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	return ext == ".yaml" || ext == ".yml"
}

// Analyze implements audit.Analyzer.
func (k Kubernetes) Analyze(f walker.File, emit func(finding.Finding)) {
	if !mayHoldWorkload(f.Content) {
		return
	}
	dec := yaml.NewDecoder(bytes.NewReader(f.Content))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			// Malformed or non-Kubernetes YAML is out of scope, not an error:
			// a Helm template or a CI config will not decode cleanly, and the
			// audit must not fail on it.
			return
		}
		root := documentRoot(&doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if scalar(mapGet(root, "kind")) == "List" {
			// What "kubectl get -o yaml" writes for more than one object.
			for _, item := range seq(mapGet(root, "items")) {
				k.inspect(f.Rel, item, emit)
			}
			continue
		}
		k.inspect(f.Rel, root, emit)
	}
}

// mayHoldWorkload reports whether content could define a workload, so that
// CRDs, CI pipelines, and other YAML skip the parser, which dominates the cost
// of an audit. It must never rule out a real manifest: any "kind" whose value
// is not plainly some other word sends the file to the parser.
func mayHoldWorkload(content []byte) bool {
	// Escapes can spell a key or value without its letters appearing.
	if bytes.Contains(content, []byte(`\x`)) || bytes.Contains(content, []byte(`\u`)) || bytes.Contains(content, []byte(`\U`)) {
		return true
	}
	key := []byte("kind")
	for rest := content; ; {
		i := bytes.Index(rest, key)
		if i < 0 {
			return false
		}
		before := bytes.TrimRight(rest[:i], " \t\r\n\"'")
		rest = rest[i+len(key):]
		v := bytes.TrimLeft(bytes.TrimLeft(rest, `"'`), " \t")
		switch {
		case bytes.HasSuffix(before, []byte("?")):
			return true // explicit "? kind" key; the colon may be lines away
		case len(v) == 0 || v[0] != ':':
			continue
		}
		v = bytes.TrimLeft(v[1:], " \t\r\n")
		v = bytes.TrimLeft(v, `"'`)
		n := 0
		for n < len(v) && isWordByte(v[n]) {
			n++
		}
		if n == 0 || workloadKinds[string(v[:n])] {
			return true
		}
	}
}

func isWordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// inspect walks from a workload root to its pod spec and container list.
// Objects of any other kind are ignored.
func (k Kubernetes) inspect(rel string, root *yaml.Node, emit func(finding.Finding)) {
	kind := scalar(mapGet(root, "kind"))
	if !workloadKinds[kind] {
		return
	}
	name := scalar(mapGet(descend(root, "metadata"), "name"))
	podSpec := podSpecOf(kind, root)
	if podSpec == nil {
		return
	}
	ctx := identity{rel: rel, kind: kind, name: name}

	k.checkPodSpec(ctx, podSpec, emit)
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, c := range seq(mapGet(podSpec, field)) {
			k.checkContainer(ctx, c, mapGet(podSpec, "securityContext"), emit)
		}
	}
}

type identity struct {
	rel, kind, name string
}

func (id identity) ev(b afind.B, node *yaml.Node) afind.B {
	b = b.Path(id.rel).Evidence("kind", id.kind)
	if id.name != "" {
		b = b.Evidence("name", id.name)
	}
	if node != nil && node.Line > 0 {
		b = b.Line(node.Line)
	}
	return b
}

func (Kubernetes) checkPodSpec(id identity, spec *yaml.Node, emit func(finding.Finding)) {
	for _, hn := range []struct {
		field, rule, label string
	}{
		{"hostPID", "drift.k8s.host-pid", "hostPID"},
		{"hostNetwork", "drift.k8s.host-network", "hostNetwork"},
		{"hostIPC", "drift.k8s.host-ipc", "hostIPC"},
	} {
		if n := mapGet(spec, hn.field); isTrue(n) {
			emit(id.ev(afind.New(hn.rule,
				"Pod shares the host's "+hn.label+" namespace",
				finding.SeverityHigh, finding.ConfidenceHigh), n).
				Tech("T1611").
				Fix("Remove " + hn.label + ": true; sharing a host namespace erases the container/host isolation boundary.").Done())
		}
	}
}

func (Kubernetes) checkContainer(id identity, c, podSC *yaml.Node, emit func(finding.Finding)) {
	cname := scalar(mapGet(c, "name"))
	sc := mapGet(c, "securityContext")
	// runAsNonRoot and runAsUser may be set on the pod, and apply to every
	// container that does not set its own.
	inherited := func(key string) *yaml.Node {
		if n := mapGet(sc, key); n != nil {
			return n
		}
		return mapGet(podSC, key)
	}
	anchor := func(preferred *yaml.Node) *yaml.Node {
		if preferred != nil {
			return preferred
		}
		if nameNode := mapGet(c, "name"); nameNode != nil {
			return nameNode
		}
		return c
	}
	withContainer := func(b afind.B, n *yaml.Node) afind.B {
		b = id.ev(b, anchor(n))
		if cname != "" {
			b = b.Evidence("container", cname)
		}
		return b
	}

	if n := mapGet(sc, "privileged"); isTrue(n) {
		emit(withContainer(afind.New("drift.k8s.privileged",
			"Container runs in privileged mode",
			finding.SeverityCritical, finding.ConfidenceHigh), n).
			Tech("T1611").
			Fix("Remove privileged: true. A privileged container holds all capabilities and can access host devices, which is a direct path to host compromise.").Done())
	}

	// runAsNonRoot defaults to false, so absence is itself the weakness; the
	// finding anchors on the securityContext, or the container, when absent.
	if runAsNonRoot := inherited("runAsNonRoot"); !isTrue(runAsNonRoot) {
		if uid := inherited("runAsUser"); scalar(uid) != "0" && uid != nil {
			// An explicit non-zero runAsUser is an acceptable alternative.
		} else {
			emit(withContainer(afind.New("drift.k8s.run-as-root",
				"Container may run as root (runAsNonRoot not set)",
				finding.SeverityMedium, finding.ConfidenceMedium), sc).
				Fix("Set securityContext.runAsNonRoot: true (and a non-zero runAsUser) so the kubelet refuses to start the container as UID 0.").Done())
		}
	}

	// allowPrivilegeEscalation defaults to true.
	if ape := mapGet(sc, "allowPrivilegeEscalation"); ape == nil || isTrue(ape) {
		emit(withContainer(afind.New("drift.k8s.privilege-escalation",
			"Container allows privilege escalation",
			finding.SeverityMedium, finding.ConfidenceMedium), ape).
			Fix("Set securityContext.allowPrivilegeEscalation: false to block setuid binaries and file capabilities from granting more privilege than the parent process.").Done())
	}

	for _, cap := range seq(descend(sc, "capabilities", "add")) {
		name := strings.ToUpper(scalar(cap))
		if dangerousCap[name] {
			emit(withContainer(afind.New("drift.k8s.dangerous-capability",
				"Container adds a dangerous Linux capability",
				finding.SeverityHigh, finding.ConfidenceHigh), cap).
				Evidence("capability", name).Tech("T1611").
				Fix("Drop ALL capabilities and add back only the specific, non-escalating ones the workload needs.").Done())
		}
	}
}

// dangerousCap lists capabilities that grant host-level power or are common
// container-escape primitives.
var dangerousCap = map[string]bool{
	"ALL": true, "SYS_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true,
	"NET_ADMIN": true, "NET_RAW": true, "DAC_READ_SEARCH": true, "SYS_BOOT": true,
}

// podSpecOf returns the pod spec node for a workload kind, descending through
// the controller's template where one exists. CronJob nests one level deeper.
func podSpecOf(kind string, root *yaml.Node) *yaml.Node {
	switch kind {
	case "Pod":
		return mapGet(root, "spec")
	case "CronJob":
		return descend(root, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		return descend(root, "spec", "template", "spec")
	}
}

// --- yaml.Node navigation helpers ---
//
// Every helper sees through aliases and returns the node they point at, since
// kubectl expands anchors before it applies a manifest.

func documentRoot(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		return deref(n.Content[0])
	}
	return n
}

// deref follows an alias to its anchor. An anchor is never itself an alias.
func deref(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// mapGet returns the value node for key in a mapping node, or nil. Keys pulled
// in with "<<" are found too, after the mapping's own.
func mapGet(n *yaml.Node, key string) *yaml.Node {
	return lookup(n, key, nil)
}

// lookup implements mapGet. merged holds the mappings already searched through
// a merge key: anchors can refer to each other in ways that would otherwise
// loop or blow up exponentially.
func lookup(n *yaml.Node, key string, merged map[*yaml.Node]bool) *yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode || merged[n] {
		return nil
	}
	hasMerge := false
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return deref(n.Content[i+1])
		}
		hasMerge = hasMerge || isMerge(n.Content[i])
	}
	if !hasMerge {
		return nil
	}
	if merged == nil {
		merged = map[*yaml.Node]bool{}
	}
	merged[n] = true
	for i := 0; i+1 < len(n.Content); i += 2 {
		if !isMerge(n.Content[i]) {
			continue
		}
		from := deref(n.Content[i+1])
		sources := []*yaml.Node{from}
		if from.Kind == yaml.SequenceNode {
			sources = from.Content
		}
		for _, src := range sources {
			if v := lookup(src, key, merged); v != nil {
				return v
			}
		}
	}
	return nil
}

func isMerge(key *yaml.Node) bool { return key.Tag == "!!merge" }

// descend follows a chain of mapping keys.
func descend(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		n = mapGet(n, k)
		if n == nil {
			return nil
		}
	}
	return n
}

func seq(n *yaml.Node) []*yaml.Node {
	n = deref(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func scalar(n *yaml.Node) string {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// isTrue reports whether n is a scalar YAML true. Kubernetes reads manifests
// with YAML 1.1 rules, under which a bare yes, y, or on is also true.
func isTrue(n *yaml.Node) bool {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return false
	}
	switch strings.ToLower(n.Value) {
	case "true":
		return true
	case "yes", "y", "on":
		return n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) == 0
	}
	return false
}
