package gcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Permission is one read-only IAM permission the collector uses.
type Permission struct {
	Name string // IAM permission
	Role string // a predefined read-only role that includes it
	Use  string // what the collector reads with it
}

// Permissions lists every IAM permission Scan uses. Each is a list
// permission; none can change anything.
var Permissions = []Permission{
	{"cloudkms.locations.list", "roles/cloudkms.viewer", "Cloud KMS locations"},
	{"cloudkms.keyRings.list", "roles/cloudkms.viewer", "Cloud KMS key rings"},
	{"cloudkms.cryptoKeys.list", "roles/cloudkms.viewer", "Cloud KMS key algorithms"},
	{"cloudkms.cryptoKeyVersions.list", "roles/cloudkms.viewer", "Cloud KMS enabled key versions"},
	{"compute.sslPolicies.list", "roles/compute.viewer", "load balancer SSL policies"},
	{"compute.targetHttpsProxies.list", "roles/compute.viewer", "HTTPS load balancers and their SSL policy"},
	{"compute.targetSslProxies.list", "roles/compute.viewer", "SSL proxy load balancers and their SSL policy"},
	{"compute.sslCertificates.list", "roles/compute.viewer", "load balancer certificates"},
	{"iam.serviceAccounts.list", "roles/iam.securityReviewer", "service accounts"},
	{"iam.serviceAccountKeys.list", "roles/iam.securityReviewer", "service account key algorithms (metadata only)"},
	{"certificatemanager.certs.list", "roles/certificatemanager.viewer", "Certificate Manager certificates"},
}

// Roles are predefined read-only roles that together cover Permissions.
var Roles = []string{"roles/cloudkms.viewer", "roles/compute.viewer", "roles/iam.securityReviewer", "roles/certificatemanager.viewer"}

func roleFor(perm string) string {
	if perm == "resourcemanager.projects.get" {
		return "roles/browser"
	}
	for _, p := range Permissions {
		if p.Name == perm {
			return p.Role
		}
	}
	return "a viewer role that includes it"
}

// Check reports what stops Scan from seeing everything: missing Application
// Default Credentials, or missing permissions on the project. It calls
// projects.testIamPermissions, which reads the caller's own permissions and
// changes nothing. An empty result means everything is in place.
func Check(ctx context.Context, opt Options) []string {
	var problems []string
	hc := opt.HTTP
	if hc == nil {
		var err error
		hc, err = NewClient(ctx)
		if err != nil {
			return []string{err.Error()}
		}
	}
	if strings.TrimSpace(opt.Project) == "" {
		return []string{"no GCP project given; pass --gcp <project-id> to check its permissions"}
	}
	c := &collector{project: opt.Project, hc: hc, ep: opt.Endpoints.withDefaults(), timeout: opt.RequestTimeout}
	if c.timeout <= 0 {
		c.timeout = 30 * time.Second
	}
	var want []string
	for _, p := range Permissions {
		want = append(want, p.Name)
	}
	var resp struct {
		Permissions []string `json:"permissions"`
	}
	u := c.ep.ResourceManager + "/v1/projects/" + url.PathEscape(opt.Project) + ":testIamPermissions"
	if err := c.do(ctx, http.MethodPost, u, map[string]any{"permissions": want}, &resp); err != nil {
		return append(problems, fmt.Sprintf("cannot check permissions on project %s: %s", opt.Project,
			describe(err, "cloudresourcemanager.googleapis.com", "resourcemanager.projects.get")))
	}
	for _, p := range Permissions {
		if !slices.Contains(resp.Permissions, p.Name) {
			problems = append(problems, fmt.Sprintf("missing %s (%s); grant %s", p.Name, p.Use, p.Role))
		}
	}
	return problems
}
