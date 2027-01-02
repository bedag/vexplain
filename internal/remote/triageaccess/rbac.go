/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package triageaccess holds the RBAC markers of what one part of the hub's install needs in another part's namespace:
// the hub's manager in that of the triage plane's servers, and vexplain-mcp in the hub's. They have a package of their
// own, left out of the other roles, because only an install that runs the triage plane grants them: they make the roles
// `manager-triage` and `mcp-instructions` in config/rbac/triage-access.
package triageaccess

// The hub's manager issues and renews the certificates of the triage plane's servers, and publishes its authority's
// certificate for their callers. No rule can limit a create to a name. The role reads and updates these four objects
// alone, and gives no access to the Secrets that an admin writes for the servers.
// +kubebuilder:rbac:groups="",resources=secrets,verbs=create,namespace=vexplain-triage,roleName=manager-triage
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;update,resourceNames=vexplain-mcp-tls;vexplain-agent-tls;vexplain-advisories-tls,namespace=vexplain-triage,roleName=manager-triage
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create,namespace=vexplain-triage,roleName=manager-triage
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;update,resourceNames=vexplain-ca,namespace=vexplain-triage,roleName=manager-triage

// vexplain-mcp reads the ConfigMaps of the instructions, which playbooks name too and which are the hub's, from its
// cache, which lists and watches them and sends no get.
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=list;watch,namespace=vexplain-hub,roleName=mcp-instructions
