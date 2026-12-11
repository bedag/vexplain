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

// Package owntoken holds the RBAC marker of the hub's access to its own cluster. The hub reaches its own cluster's spoke
// with the token of the ServiceAccount vexplain-hub, as it reaches any other spoke, and requests that token itself, in
// the spoke's namespace. The marker has a package of its own, left out of the manager's roles, because only the install
// that declares the hub's own Spoke grants it: it makes the role `hub-own-token` in config/rbac/own-token.
package owntoken

// Account is the hub's account on its own cluster, the only ServiceAccount whose token the hub requests there. The
// marker below grants its token, and the Renewer refuses every other account before it asks, since the hub's manager
// holds the token of its own account too.
const Account = "vexplain-hub"

// The token of the hub's account on its own cluster, and no other.
// +kubebuilder:rbac:groups="",resources=serviceaccounts/token,resourceNames=vexplain-hub,verbs=create,namespace=vexplain-system
