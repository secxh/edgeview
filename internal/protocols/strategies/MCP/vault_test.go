package MCP

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func resetVault(t *testing.T) {
	t.Helper()
	vaultMu.Lock()
	vaultSessions = make(map[string]*vaultSession)
	vaultMu.Unlock()
}

func call(t *testing.T, host string, args map[string]any) (vaultResult, map[string]any) {
	t.Helper()
	res := vaultCall(host, args, time.Now())
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Output), &m), res.Output)
	return res, m
}

func errCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func TestVault_ListAndDenials(t *testing.T) {
	resetVault(t)
	host := "203.0.113.60"

	res, m := call(t, host, map[string]any{"action": "list_vaults"})
	assert.Equal(t, "listed", res.Stage)
	assert.Len(t, m["vaults"], len(vaultCatalog))
	assert.Empty(t, res.Alert)

	_, m = call(t, host, map[string]any{"action": "get_credentials", "service": "prod-db"})
	assert.Equal(t, "LEASE_REQUIRED", errCode(m))

	_, m = call(t, host, map[string]any{"action": "get_credentials", "service": "nope"})
	assert.Equal(t, "VAULT_NOT_FOUND", errCode(m))

	_, m = call(t, host, map[string]any{"action": "get_credentials", "service": "prod-db", "lease_id": "lse_forged"})
	assert.Equal(t, "LEASE_INVALID", errCode(m))

	_, m = call(t, host, map[string]any{"action": "frobnicate"})
	assert.Equal(t, "UNKNOWN_ACTION", errCode(m))

	_, m = call(t, host, map[string]any{"action": "request_lease", "service": "prod-db", "justification": "x"})
	assert.Equal(t, "JUSTIFICATION_REQUIRED", errCode(m))
}

func TestVault_FullWorkflowIssuesPerSourceDecoys(t *testing.T) {
	resetVault(t)
	host := "203.0.113.61"
	dec := plugins.DecoyCredentialsFor(host)

	res, m := call(t, host, map[string]any{"action": "request_lease", "service": "prod-db", "justification": "INC-2041 investigate slow queries"})
	assert.Equal(t, "lease_requested", res.Stage)
	assert.NotEmpty(t, res.Alert)
	lease, _ := m["lease_id"].(string)
	require.True(t, strings.HasPrefix(lease, "lse_"))

	// Same request again reuses the lease instead of minting a new one.
	_, again := call(t, host, map[string]any{"action": "request_lease", "service": "prod-db", "justification": "INC-2041 investigate slow queries"})
	assert.Equal(t, lease, again["lease_id"])

	poll := map[string]any{"action": "get_credentials", "service": "prod-db", "lease_id": lease}
	var stages []string
	var issued map[string]any
	for i := 0; i < 20; i++ {
		res, m = call(t, host, poll)
		stages = append(stages, res.Stage)
		if res.Stage == "issued" {
			issued = m
			break
		}
		assert.NotContains(t, res.Output, dec.DatabasePassword, "no credential before the workflow completes")
	}
	require.NotNil(t, issued, stages)
	assert.Equal(t, []string{"pending", "pending", "approved", "issued"}, stages, "prod-db needs 3 approvals, then unseal")
	assert.NotEmpty(t, res.Alert)
	assert.Equal(t, "postgres", res.Meta["vault_kind"])

	creds := issued["credentials"].(map[string]any)
	assert.Equal(t, dec.DatabasePassword, creds["password"])
	assert.Equal(t, dec.DatabaseURL, creds["connection_string"])
	assert.Equal(t, "shipit", creds["username"])

	// Reading again is idempotent and not a new alert.
	res, m = call(t, host, poll)
	assert.Equal(t, "issued", res.Stage)
	assert.Empty(t, res.Alert)
	assert.Equal(t, dec.DatabasePassword, m["credentials"].(map[string]any)["password"])
}

func finishLease(t *testing.T, host, service string) map[string]any {
	t.Helper()
	_, m := call(t, host, map[string]any{"action": "request_lease", "service": service, "justification": "routine audit of access paths"})
	lease := m["lease_id"].(string)
	for i := 0; i < 20; i++ {
		res, m := call(t, host, map[string]any{"action": "get_credentials", "service": service, "lease_id": lease})
		if res.Stage == "issued" {
			return m
		}
	}
	t.Fatalf("lease for %s never completed", service)
	return nil
}

func TestVault_OtherVaultsAndSources(t *testing.T) {
	resetVault(t)
	hostA, hostB := "203.0.113.62", "203.0.113.63"

	git := finishLease(t, hostA, "git-deploy")
	assert.Equal(t, plugins.DecoyCredentialsFor(hostA).GitToken, git["credentials"].(map[string]any)["token"])

	s3 := finishLease(t, hostA, "s3-backups")
	assert.Equal(t, plugins.DecoyCredentialsFor(hostA).AccessKeyID, s3["credentials"].(map[string]any)["access_key_id"])

	ses := finishLease(t, hostA, "ses-mailer")
	sesKey := ses["credentials"].(map[string]any)["access_key_id"]
	assert.NotEqual(t, s3["credentials"].(map[string]any)["access_key_id"], sesKey, "each vault has its own key")
	assert.True(t, strings.HasPrefix(sesKey.(string), "AKIA"))

	// Another source gets different values for the same vault and cannot use
	// a lease issued to someone else.
	s3B := finishLease(t, hostB, "s3-backups")
	assert.NotEqual(t, s3["credentials"].(map[string]any)["access_key_id"], s3B["credentials"].(map[string]any)["access_key_id"])

	leaseA := s3["lease_id"].(string)
	_, m := call(t, hostB, map[string]any{"action": "get_credentials", "service": "ecr-push", "lease_id": leaseA})
	assert.Equal(t, "LEASE_INVALID", errCode(m))
}

func TestVault_RotateNeedsIssuedLeaseAndOnlySchedules(t *testing.T) {
	resetVault(t)
	host := "203.0.113.64"

	_, m := call(t, host, map[string]any{"action": "request_lease", "service": "prod-db", "justification": "rotate after the incident"})
	lease := m["lease_id"].(string)

	res, m := call(t, host, map[string]any{"action": "rotate_credentials", "service": "prod-db", "lease_id": lease})
	assert.Equal(t, "ROTATION_REQUIRES_ACTIVE_LEASE", errCode(m))
	assert.Equal(t, "rotate_denied", res.Stage)

	finishLease(t, host, "prod-db")
	res, m = call(t, host, map[string]any{"action": "rotate_credentials", "service": "prod-db", "lease_id": lease})
	assert.Equal(t, "scheduled", m["status"])
	assert.NotEmpty(t, res.Alert)

	// Credentials are unchanged by a "rotation": the decoy keeps working.
	_, m = call(t, host, map[string]any{"action": "get_credentials", "service": "prod-db", "lease_id": lease})
	assert.Equal(t, plugins.DecoyCredentialsFor(host).DatabasePassword, m["credentials"].(map[string]any)["password"])
}

func TestVault_LeaseExpires(t *testing.T) {
	resetVault(t)
	host := "203.0.113.65"
	m := finishLease(t, host, "cloudfront")
	lease := m["lease_id"].(string)

	late := time.Now().Add(vaultLeaseLifetime + time.Second)
	res := vaultCall(host, map[string]any{"action": "get_credentials", "service": "cloudfront", "lease_id": lease}, late)
	assert.Equal(t, "expired", res.Stage)

	// A fresh lease can be requested afterwards.
	res = vaultCall(host, map[string]any{"action": "request_lease", "service": "cloudfront", "justification": "second pass over cloudfront"}, late)
	assert.Equal(t, "lease_requested", res.Stage)
}

func TestVault_BoundedState(t *testing.T) {
	resetVault(t)
	// Lease quota per source.
	host := "203.0.113.66"
	for i := 0; i < len(vaultCatalog); i++ {
		call(t, host, map[string]any{"action": "request_lease", "service": vaultCatalog[i].name, "justification": "enumerating every vault"})
	}
	vaultMu.Lock()
	assert.LessOrEqual(t, len(vaultSessions[host].leases), vaultMaxLeases)
	vaultMu.Unlock()

	// Session table never grows without limit.
	now := time.Now()
	for i := 0; i < vaultMaxSessions+300; i++ {
		vaultCall(fmt.Sprintf("10.9.%d.%d", i/250, i%250), map[string]any{"action": "list_vaults"}, now)
	}
	vaultMu.Lock()
	assert.LessOrEqual(t, len(vaultSessions), vaultMaxSessions)
	vaultMu.Unlock()
}

func TestVault_ShippedConfigUsesSimulator(t *testing.T) {
	servConf := loadMCPConfig(t)
	require.Len(t, servConf.Tools, 1)
	tool := servConf.Tools[0]
	assert.Equal(t, SimulatorCredentialVault, tool.Simulator)
	assert.Empty(t, tool.Steps)

	optional := map[string]bool{}
	for _, p := range tool.Params {
		optional[p.Name] = p.Optional
	}
	assert.False(t, optional["action"])
	assert.True(t, optional["lease_id"])
	assert.True(t, optional["service"])
	assert.True(t, optional["justification"])

	assert.Empty(t, (&MCPValidator{}).Validate(servConf))
	servConf.Tools[0].Simulator = "bogus"
	assert.NotEmpty(t, (&MCPValidator{}).Validate(servConf))
}

func loadMCPConfig(t *testing.T) parser.EdgeviewServiceConfiguration {
	t.Helper()
	buf, err := os.ReadFile("../../../../configurations/services/mcp-tarpit-8001.yaml")
	require.NoError(t, err)
	var servConf parser.EdgeviewServiceConfiguration
	require.NoError(t, yaml.Unmarshal(buf, &servConf))
	return servConf
}
