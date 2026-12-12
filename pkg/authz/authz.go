// Package authz maps platform roles to permissions.
//
// permissions.json is the single source of truth for the role model. Roles
// are issued by the identity provider as realm roles; permissions follow
// the pattern <domain>.<resource>.<verb>.
package authz

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/commonvtake/parallelf/pkg/authn"
	"github.com/commonvtake/parallelf/pkg/httpx"
)

// Permissions used by Go services.
const (
	SystemStatusRead   = "system.status.read"
	CoreProjectsRead   = "core.projects.read"
	CoreProjectsCreate = "core.projects.create"
	CoreProjectsDelete = "core.projects.delete"

	CloudResourcesRead   = "cloud.resources.read"   // nodes, catalogue, networks, workloads, metrics
	CloudWorkloadsManage = "cloud.workloads.manage" // create, start, stop, retry, delete workloads
	CloudNetworksManage  = "cloud.networks.manage"  // create and delete networks
	CloudNodesManage     = "cloud.nodes.manage"     // cordon, uncordon and remove nodes
	CloudQuotasManage    = "cloud.quotas.manage"    // change project quotas
	CloudAuditRead       = "cloud.audit.read"       // read and verify the cloud audit trail

	VPNResourcesRead  = "vpn.resources.read"  // gateways, policies and the caller's own devices
	VPNDevicesUse     = "vpn.devices.use"     // enrol, activate, deactivate and revoke one's own devices
	VPNDevicesManage  = "vpn.devices.manage"  // every user's devices: view, regroup, revoke
	VPNPoliciesManage = "vpn.policies.manage" // create and delete access policies
	VPNGatewaysManage = "vpn.gateways.manage" // remove gateways
	VPNAuditRead      = "vpn.audit.read"      // read and verify the VPN audit trail

	NetworkResourcesRead = "network.resources.read" // sensors, events, assets, alerts, incidents, scopes
	NetworkAlertsTriage  = "network.alerts.triage"  // acknowledge, close and suppress alerts; incidents and evidence
	NetworkScopesManage  = "network.scopes.manage"  // issue and revoke discovery scopes
	NetworkSensorsManage = "network.sensors.manage" // remove sensors
	NetworkAuditRead     = "network.audit.read"     // read and verify the NetGuard audit trail

	// CloudLabProvision lets the Security Lab's service account create and
	// delete lab networks and workloads on lab networks, and nothing else.
	CloudLabProvision = "cloud.lab.provision"

	LabResourcesRead      = "lab.resources.read"      // targets, environments, experiments, findings
	LabEnvironmentsManage = "lab.environments.manage" // start and destroy lab environments
	LabFindingsManage     = "lab.findings.manage"     // record experiments and findings
	LabAuditRead          = "lab.audit.read"          // read and verify the Security Lab audit trail

	AIInvestigationsRead = "ai.investigations.read" // investigations, their steps and reports
	AIInvestigationsRun  = "ai.investigations.run"  // start an investigation
	AIReportsApprove     = "ai.reports.approve"     // approve a validated report onto its incident
	AIAuditRead          = "ai.audit.read"          // read and verify the AI Investigator audit trail
)

//go:embed permissions.json
var permissionsJSON []byte

var rolePermissions = mustLoad(permissionsJSON)

func mustLoad(raw []byte) map[string]map[string]struct{} {
	var doc struct {
		Roles map[string][]string `json:"roles"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		panic(fmt.Sprintf("authz: invalid permissions.json: %v", err))
	}
	out := make(map[string]map[string]struct{}, len(doc.Roles))
	for role, perms := range doc.Roles {
		set := make(map[string]struct{}, len(perms))
		for _, p := range perms {
			set[p] = struct{}{}
		}
		out[role] = set
	}
	return out
}

// Roles returns every role defined in the role model, sorted.
func Roles() []string {
	roles := make([]string, 0, len(rolePermissions))
	for role := range rolePermissions {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles
}

// Allowed reports whether any of roles grants permission. Unknown roles
// grant nothing.
func Allowed(roles []string, permission string) bool {
	for _, role := range roles {
		if _, ok := rolePermissions[role][permission]; ok {
			return true
		}
	}
	return false
}

// PermissionsFor returns the sorted union of permissions granted by roles.
func PermissionsFor(roles []string) []string {
	set := make(map[string]struct{})
	for _, role := range roles {
		for p := range rolePermissions[role] {
			set[p] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// RequireAny returns middleware that admits callers holding at least one
// of permissions; handlers narrow what each permission allows. It must run
// after authn.Require.
func RequireAny(permissions ...string) httpx.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := authn.PrincipalFrom(r.Context())
			if !ok {
				httpx.WriteProblem(w, r, httpx.Unauthorized("A bearer access token is required."))
				return
			}
			for _, p := range permissions {
				if Allowed(principal.Roles, p) {
					next.ServeHTTP(w, r)
					return
				}
			}
			httpx.WriteProblem(w, r, httpx.Forbidden("Your role does not grant "+strings.Join(permissions, " or ")+"."))
		})
	}
}

// Require returns middleware that rejects callers lacking permission. It
// must run after authn.Require.
func Require(permission string) httpx.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			principal, ok := authn.PrincipalFrom(r.Context())
			if !ok {
				httpx.WriteProblem(w, r, httpx.Unauthorized("A bearer access token is required."))
				return
			}
			if !Allowed(principal.Roles, permission) {
				httpx.WriteProblem(w, r, httpx.Forbidden("Your role does not grant "+permission+"."))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
