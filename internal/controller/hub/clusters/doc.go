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

// Package clusters holds what the hub last read of its clusters, in a Registry: the labels of their namespaces and a
// snapshot of their discovery, which the sets of the Spokes keep, and which stay while a cluster is out of reach. The
// Playbook controller asks through Kinds whether one of them serves a kind. NewClient builds the clients of the hub API
// server and of a spoke API server.
package clusters
