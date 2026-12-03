package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func importTwo(t *testing.T, s *Server) {
	t.Helper()
	csv := "system_type,name,algorithm,key_bits,exposure\nwifi,office RADIUS,RSA,2048,internal\nipsec,tunnel,ML-KEM-768,,internet\n"
	if err := s.Import(bg, "systems.csv", []byte(csv)); err != nil {
		t.Fatal(err)
	}
	s.Wait()
}

// The dashboard's listener serves MCP at /mcp, behind the same
// localhost-only Host check.
func TestMCPOverHTTP(t *testing.T) {
	s := openServer(t)
	importTwo(t, s)
	ts := httptest.NewUnstartedServer(nil)
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	ts.Config.Handler = s.handler(false, port)
	ts.Start()
	defer ts.Close()

	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(bg, &mcp.StreamableClientTransport{Endpoint: ts.URL + MCPPath}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(bg, &mcp.CallToolParams{Name: "list_findings"})
	if err != nil || res.IsError {
		t.Fatalf("list_findings: %v %+v", err, res)
	}
	var out struct{ Total int }
	raw, _ := json.Marshal(res.StructuredContent)
	json.Unmarshal(raw, &out)
	if out.Total != 2 {
		t.Fatalf("findings over MCP: %s", raw)
	}

	// Another Host (DNS rebinding) is refused, as on every route.
	req, _ := http.NewRequest("POST", ts.URL+MCPPath, strings.NewReader(`{}`))
	req.Host = "attacker.example:" + port
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("foreign Host: status %d", resp.StatusCode)
	}
}

func TestReader(t *testing.T) {
	if _, err := OpenReader(t.TempDir()); !errors.Is(err, ErrNoData) {
		t.Fatalf("empty dir: %v", err)
	}
	s := openServer(t)
	importTwo(t, s)
	rd, err := OpenReader(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	r, err := rd.Current(bg)
	if err != nil || r == nil || len(r.Findings) != 2 {
		t.Fatalf("current: %v %+v", err, r)
	}
	cs, err := rd.Connections(bg)
	if err != nil || len(cs) != 1 || cs[0].Assets != 2 {
		t.Fatalf("connections: %v %+v", err, cs)
	}
	if _, err := rd.Changes(bg, 10); err != nil {
		t.Fatal(err)
	}
}
