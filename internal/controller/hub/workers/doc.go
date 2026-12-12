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

// Package workers runs a set of workers for each Ready Spoke: the copier of its cluster's records into the hub API
// server, the builder of its cluster's reports, the writer of its cluster's heartbeats, the watch of its Namespaces
// and the reader of its discovery, each with its own watches, queues and goroutines, reaching the cluster only through
// the Spoke's clients. A Spoke's finalizer lets the controller clean up after its cluster, and a
// sweep deletes the copies of any cluster that no Spoke names.
package workers
