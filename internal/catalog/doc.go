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

// Package catalog holds what the collectors declare, gathered on the hub from their CollectorHeartbeats: the types that
// each produces, with their subject kinds, schemas and maximum ages, the kinds that they introduce, their operations
// and feeds, and whether each collector's heartbeat from each cluster is fresh. A collector whose heartbeat went stale
// keeps its types and kinds in the catalog, unless a fresh heartbeat declares them, until its heartbeat goes. It knows
// no Kubernetes client: the hub hands it each heartbeat that it holds, so that it is tested without any server.
package catalog
