package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"vk-ssl-auto-deploy-go/internal/service"
)

type deploymentRequest struct {
	FileName string                     `json:"fileName"`
	Servers  []service.NginxServerBlock `json:"servers"`
}

type deploymentTrace struct {
	lists     int
	scanned   []string
	submitted []deploymentRequest
}

func deploymentFixture(t *testing.T, certs []service.LocalCertInfo, scan scanResult) (*app, *bytes.Buffer, *deploymentTrace) {
	t.Helper()
	trace := &deploymentTrace{}
	a, output := testApp(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/api/certs/local":
			trace.lists++
			rows := append([]service.LocalCertInfo{}, certs...)
			// The backend may return a different order between views.
			if trace.lists%2 == 0 {
				for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
					rows[i], rows[j] = rows[j], rows[i]
				}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": rows})
		case "/admin/api/nginx/scan-servers":
			var req deploymentRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			trace.scanned = append(trace.scanned, req.FileName)
			json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "data": scan})
		case "/admin/api/nginx/deploy-ssl":
			var req deploymentRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			trace.submitted = append(trace.submitted, req)
			fmt.Fprint(w, `{"code":0,"msg":"success"}`)
		case "/admin/api/logs/ws":
			w.WriteHeader(404)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
	a.interactive = true
	a.options.yes, a.options.baota = true, "off"
	return a, output, trace
}

func selectionCertificates() []service.LocalCertInfo {
	return []service.LocalCertInfo{
		{FileName: "z.example.com", Domains: []string{"z.example.com"}, RemainingDays: 1},
		{FileName: "b.example.com", Domains: []string{"b.example.com"}, RemainingDays: 80},
		{FileName: "a.example.com", Domains: []string{"a.example.com"}, RemainingDays: 30},
	}
}

func selectionSites() scanResult {
	return scanResult{
		Matched:   []service.NginxServerBlock{{ServerNames: []string{"full.example.com"}, Writable: true}},
		Partial:   []service.NginxServerBlock{{ServerNames: []string{"partial.example.com"}, Writable: true}},
		Unmatched: []service.NginxServerBlock{{ServerNames: []string{"unmatched.example.com"}, Writable: true}},
	}
}

func numberedCertificates(output string) map[int]string {
	rows := make(map[int]string)
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if number, err := strconv.Atoi(fields[0]); err == nil {
			rows[number] = fields[1]
		}
	}
	return rows
}

func TestCertificateNumbersMatchAcrossFilteredListAndDeployment(t *testing.T) {
	for _, reference := range []string{"2", "b.example.com"} {
		t.Run(reference, func(t *testing.T) {
			a, output, trace := deploymentFixture(t, selectionCertificates(), selectionSites())
			a.options.filter = "b.example.com"
			if err := a.certCommand(context.Background(), []string{"list"}); err != nil {
				t.Fatal(err)
			}
			if got := numberedCertificates(output.String()); !reflect.DeepEqual(got, map[int]string{2: "b.example.com"}) {
				t.Fatalf("filtered numbers: %v", got)
			}
			output.Reset()
			a.in = bufio.NewReader(strings.NewReader("\n"))
			if err := a.nginxCommand(context.Background(), []string{"deploy", reference}); err != nil {
				t.Fatal(err)
			}
			want := map[int]string{1: "a.example.com", 2: "b.example.com", 3: "z.example.com"}
			if got := numberedCertificates(output.String()); !reflect.DeepEqual(got, want) {
				t.Fatalf("deployment numbers: %v", got)
			}
			if trace.lists != 2 || !reflect.DeepEqual(trace.scanned, []string{"b.example.com"}) || len(trace.submitted) != 1 || trace.submitted[0].FileName != "b.example.com" {
				t.Fatalf("wrong selected certificate: %+v", trace)
			}
		})
	}
}

func TestDeploymentCertificateSelectionFromBothMenus(t *testing.T) {
	for _, input := range []string{"5\n2\n1\n0\n", "6\n3\n2\n1\n0\n"} {
		a, _, trace := deploymentFixture(t, selectionCertificates(), selectionSites())
		a.in = bufio.NewReader(strings.NewReader(input))
		if err := a.menu(context.Background()); err != nil {
			t.Fatal(err)
		}
		if trace.lists != 1 || !reflect.DeepEqual(trace.scanned, []string{"b.example.com"}) || len(trace.submitted) != 1 || trace.submitted[0].FileName != "b.example.com" {
			t.Fatalf("menu selected wrong certificate: %+v", trace)
		}
	}
}

func TestInvalidOrMissingCertificatesNeverStartDeployment(t *testing.T) {
	for _, reference := range []string{"0", "-1", "4", "missing.example.com", ""} {
		a, _, trace := deploymentFixture(t, selectionCertificates(), selectionSites())
		a.in = bufio.NewReader(strings.NewReader("\n"))
		if err := a.nginxCommand(context.Background(), []string{"deploy", reference}); err == nil {
			t.Fatalf("accepted %q", reference)
		}
		if len(trace.scanned) != 0 || len(trace.submitted) != 0 {
			t.Fatalf("invalid reference started a deployment: %+v", trace)
		}
	}
	a, _, trace := deploymentFixture(t, nil, selectionSites())
	if err := a.nginxCommand(context.Background(), []string{"deploy"}); err == nil {
		t.Fatal("empty certificate list accepted")
	}
	if len(trace.scanned) != 0 {
		t.Fatal("empty list started a scan")
	}
}

func TestDeploymentScopeChoices(t *testing.T) {
	for _, tc := range []struct {
		name, input        string
		want               []string
		allMatched, noFull bool
	}{
		{"default-full-only", "\n", []string{"full.example.com"}, false, false},
		{"full-only", "1\n", []string{"full.example.com"}, false, false},
		{"full-and-partial", "2\n", []string{"full.example.com", "partial.example.com"}, false, false},
		{"custom-partial", "3\n2,2\n", []string{"partial.example.com"}, false, false},
		{"custom-chinese-comma", "3\n2，1\n", []string{"partial.example.com", "full.example.com"}, false, false},
		{"invalid-scope", "4\n", nil, false, false},
		{"unmatched-index", "3\n3\n", nil, false, false},
		{"zero-index", "3\n0\n", nil, false, false},
		{"empty-custom", "3\n\n", nil, false, false},
		{"no-full-default", "\n", nil, false, true},
		{"no-full-explicit-partial", "2\n", []string{"partial.example.com"}, false, true},
		{"script-full-only", "", []string{"full.example.com"}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := selectionSites()
			if tc.noFull {
				scan.Matched = nil
			}
			a, _, trace := deploymentFixture(t, selectionCertificates(), scan)
			a.in = bufio.NewReader(strings.NewReader(tc.input))
			a.options.allMatched = tc.allMatched
			a.interactive = !tc.allMatched
			err := a.deployNginx(context.Background(), "a.example.com")
			if tc.want == nil {
				if err == nil || len(trace.submitted) != 0 {
					t.Fatalf("invalid selection deployed: %v, %+v", err, trace)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(trace.submitted) != 1 {
				t.Fatalf("deployments: %+v", trace)
			}
			var got []string
			for _, site := range trace.submitted[0].Servers {
				got = append(got, site.ServerNames[0])
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("selected=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestPromptedDeploymentAcceptsFlags(t *testing.T) {
	o, cmd, err := parseOptions([]string{"nginx", "deploy", "--baota", "off", "--yes"})
	if err != nil {
		t.Fatal(err)
	}
	if err := validateOptions(o, cmd); err != nil {
		t.Fatal(err)
	}
}
