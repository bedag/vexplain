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

// Package copier keeps the hub API server's copy of a cluster's evidence equal to the records that the cluster's spoke
// API server holds, where the hub's engine reads them. Each Spoke's set of workers runs a copier of its cluster. A record
// waits until the hub holds the heartbeat of its collector, which says which kinds of subject belong to no cluster.
package copier
