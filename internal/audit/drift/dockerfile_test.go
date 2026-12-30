package drift

import (
	"slices"
	"testing"

	"github.com/codext4fn-afk/sentineltriage/internal/audit/walker"
	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

func analyze(a interface {
	Applies(string) bool
	Analyze(walker.File, func(finding.Finding))
}, rel, body string) []finding.Finding {
	f := walker.File{Rel: rel, Content: []byte(body)}
	if !a.Applies(f.Rel) {
		return nil
	}
	var out []finding.Finding
	a.Analyze(f, func(x finding.Finding) { out = append(out, x) })
	return out
}

func ruleIDs(fs []finding.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	slices.Sort(ids)
	return ids
}

func has(fs []finding.Finding, rule string) *finding.Finding {
	for i := range fs {
		if fs[i].RuleID == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestDockerfileApplies(t *testing.T) {
	d := Dockerfile{}
	for _, name := range []string{"Dockerfile", "api.Dockerfile", "Dockerfile.ci", "Containerfile", "dockerfile", "api.dockerfile"} {
		if !d.Applies(name) {
			t.Errorf("%s should apply", name)
		}
	}
	for _, name := range []string{"dockerfile.md", "dockerfile.go", "notes.txt", "k8s.yaml"} {
		if d.Applies(name) {
			t.Errorf("%s should not apply", name)
		}
	}
}

func TestDockerfileInsecure(t *testing.T) {
	body := `
FROM golang:latest AS build
RUN curl -sSL https://example.com/install.sh | bash
ADD https://example.com/tool.tar.gz /opt/

FROM alpine:latest
ADD https://example.com/app /app
`
	fs := analyze(Dockerfile{}, "Dockerfile", body)
	want := []string{
		"drift.dockerfile.add-url", "drift.dockerfile.add-url",
		"drift.dockerfile.remote-exec",
		"drift.dockerfile.root-user",
		"drift.dockerfile.unpinned-base", "drift.dockerfile.unpinned-base",
	}
	if got := ruleIDs(fs); !slices.Equal(got, want) {
		t.Errorf("rules = %v,\nwant %v", got, want)
	}
	if f := has(fs, "drift.dockerfile.root-user"); f == nil || f.Location.StartLine != 6 {
		t.Errorf("root-user should anchor on final FROM line 6, got %+v", f)
	}
}

func TestDockerfileSecureIsQuiet(t *testing.T) {
	body := `
FROM golang:1.25@sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + ` AS build
RUN echo build

FROM gcr.io/distroless/static:nonroot@sha256:` + "1111111111111111111111111111111111111111111111111111111111111111" + `
USER 65532:65532
COPY --from=build /app /app
`
	if fs := analyze(Dockerfile{}, "Dockerfile", body); len(fs) != 0 {
		t.Errorf("pinned, non-root Dockerfile produced findings: %v", ruleIDs(fs))
	}
}

func TestDockerfileRegistryPortIsNotATag(t *testing.T) {
	// localhost:5000/img is untagged (the colon is a port); should flag as
	// unpinned, and must not misread "5000/img" as a tag.
	fs := analyze(Dockerfile{}, "Dockerfile", "FROM localhost:5000/img\nUSER app\n")
	if has(fs, "drift.dockerfile.unpinned-base") == nil {
		t.Error("registry-port image not detected as unpinned")
	}
}

func TestDockerfileRootDetectedWhenNoUser(t *testing.T) {
	fs := analyze(Dockerfile{}, "Dockerfile", "FROM alpine:3.20\nCMD [\"/bin/sh\"]\n")
	if has(fs, "drift.dockerfile.root-user") == nil {
		t.Error("missing USER should flag root execution")
	}
}

func TestDockerfileContinuationLineJoining(t *testing.T) {
	// The pipe-to-shell spans a continuation; detection must see the joined form.
	body := "FROM alpine:3.20\nUSER app\nRUN curl -sSL https://x/y.sh \\\n  | sh\n"
	if has(analyze(Dockerfile{}, "Dockerfile", body), "drift.dockerfile.remote-exec") == nil {
		t.Error("continuation join failed; remote-exec not detected")
	}
}

func TestDockerfileRules(t *testing.T) {
	const (
		unpinned = "drift.dockerfile.unpinned-base"
		addURL   = "drift.dockerfile.add-url"
		remote   = "drift.dockerfile.remote-exec"
		root     = "drift.dockerfile.root-user"
	)
	const from = "FROM alpine:3.20\nUSER app\n"
	for _, tc := range []struct {
		name, body string
		want       []string
	}{
		{"platform flag is not the image", "FROM --platform=$BUILDPLATFORM golang:1.25\nUSER app\n", nil},
		{"platform flag, unpinned image", "FROM --platform=linux/amd64 golang\nUSER app\n", []string{unpinned}},
		{"scratch cannot be pinned", "FROM scratch\nUSER 1000\n", nil},
		{"stage reference", "FROM golang:1.25 AS Build\nFROM build\nUSER app\n", nil},
		{"user inherited from stage", "FROM alpine:3.20 AS base\nUSER app\nFROM base\n", nil},
		{"root inherited from stage", "FROM alpine:3.20 AS base\nUSER root\nFROM base\n", []string{root}},
		{"user of an unrelated stage", "FROM alpine:3.20 AS a\nUSER app\nFROM alpine:3.20\n", []string{root}},
		{"quoted root", "FROM alpine:3.20\nUSER \"root\"\n", []string{root}},
		{"arg default pinned", "ARG V=1.25\nFROM golang:${V}\nUSER app\n", nil},
		{"arg default latest", "ARG V=latest\nFROM golang:$V\nUSER app\n", []string{unpinned}},
		{"arg default whole image", "ARG BASE=\"alpine:3.20\"\nFROM ${BASE}\nUSER app\n", nil},
		{"arg inline default", "ARG V\nFROM golang:${V:-latest}\nUSER app\n", []string{unpinned}},
		{"arg without default", "ARG BASE\nFROM $BASE\nUSER app\n", nil},
		{"tab after keyword", "FROM\talpine\nUSER\tapp\n", []string{unpinned}},

		{"comment inside continuation", from + "RUN curl https://x/y \\\n  # why\n  | sh\n", []string{remote}},
		{"blank line inside continuation", from + "RUN curl https://x/y \\\n\n  | sh\n", []string{remote}},
		{"crlf", "FROM alpine:3.20\r\nUSER app\r\nRUN curl https://x/y \\\r\n | sh\r\n", []string{remote}},
		{"sudo with options", from + "RUN curl -fsSL https://x/y | sudo -E bash -\n", []string{remote}},
		{"sudo as user", from + "RUN curl https://x/y | sudo -u root bash\n", []string{remote}},
		{"shell by path", from + "RUN wget -qO- https://x/y | /bin/sh\n", []string{remote}},
		{"assignment before shell", from + "RUN curl https://x/y | VERSION=1 sh -\n", []string{remote}},
		{"pipe into something else", from + "RUN curl https://x/y | tar xz\n", nil},
		{"or, not pipe", from + "RUN curl https://x/y || sh fallback.sh\n", nil},

		{"heredoc body is not instructions", from + "RUN python3 <<EOF\nfrom os import path\nuser = 1\nEOF\n", nil},
		{"heredoc run by the shell", from + "RUN <<EOF\nset -e\ncurl https://x/y | sh\nEOF\n", []string{remote}},
		{"heredoc with tabs and quotes", from + "RUN bash <<-'EOF'\n\tcurl https://x/y | sh\n\tEOF\nUSER root\n", []string{remote, root}},
		{"heredoc written to a file", from + "RUN cat <<EOF > notes\ncurl https://x/y | sh\nEOF\n", nil},
		{"copy heredocs", from + "COPY <<a <<b /etc/\nFROM x\na\nUSER root\nb\n", nil},
		{"shift is not a heredoc", from + "RUN echo $((1<<N)) && echo <<nope\nUSER root\n", []string{root}},

		{"add with flags", from + "ADD --chown=1:1 https://x/y /y\n", []string{addURL}},
		{"add with checksum", from + "ADD --checksum=sha256:00 https://x/y /y\n", nil},
		{"add json form", from + "ADD [\"https://x/y\", \"/y\"]\n", []string{addURL}},
		{"add second source", from + "ADD a https://x/y /y/\n", []string{addURL}},
	} {
		if got := ruleIDs(analyze(Dockerfile{}, "Dockerfile", tc.body)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: rules = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func FuzzDockerfile(f *testing.F) {
	f.Add("FROM a AS b\nRUN <<EOF\nx\nEOF\nFROM b\n")
	f.Add("ARG A=${B:-c}\nFROM $A\\\n#\n")
	f.Fuzz(func(t *testing.T, body string) {
		lines := len(body) + 1
		for _, x := range analyze(Dockerfile{}, "Dockerfile", body) {
			if x.Location.StartLine < 1 || x.Location.StartLine > lines {
				t.Fatalf("line %d out of range", x.Location.StartLine)
			}
		}
	})
}
