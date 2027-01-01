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

package collector

import (
	"strings"

	"google.golang.org/grpc"

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
)

// formerAPIVersion is the version of the collector API before APIVersion. The messages of both are the same on the
// wire, and only the names of the services differ. The vexplain of a cluster that isn't upgraded yet asks under it, so
// a collector answers under both.
const formerAPIVersion = "v1alpha2"

// registerFormer registers the services of the collector API under their former names too.
func (s *server) registerFormer(to grpc.ServiceRegistrar) {
	identity, evidence := collectorv1beta1.Identity_ServiceDesc, collectorv1beta1.Evidence_ServiceDesc
	identity.ServiceName = formerName(identity.ServiceName)
	evidence.ServiceName = formerName(evidence.ServiceName)
	to.RegisterService(&identity, s.identity)
	to.RegisterService(&evidence, s.evidence)
}

// formerName is the name that a service of the collector API has in formerAPIVersion.
func formerName(service string) string {
	return strings.Replace(service, "."+APIVersion+".", "."+formerAPIVersion+".", 1)
}
