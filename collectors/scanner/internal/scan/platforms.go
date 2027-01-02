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

package scan

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// podRef names a pod.
type podRef struct{ namespace, name string }

// presenceOf is what a scan takes from the presence records of the image, which are its inputs.
type presenceOf struct {
	// repositories are the repositories that the image was pulled from, sorted, maxRepositories at most.
	repositories []string
	// own are those that the collector's own cluster pulled it from, sorted, maxRepositories at most.
	own []string
	// pods are the pods of the collector's own cluster that run the image, maxPods at most: the only pods whose pull
	// secrets the collector may be allowed to read. The pods of CronJobs come after all others, sorted within each part.
	pods []podRef
	// platforms are the platforms of the pods of every cluster, sorted: the platforms that the fleet runs the image on.
	platforms []string
}

// readPresence reads the presence records among inputs. A presence of an image ID or of a reference is left out, as no
// registry can serve it. One of any other digest kind counts, also of a later one that this scanner doesn't know, from
// a cluster's newer collector: a pull that fails shows, a platform left out wouldn't. A pod that says no platform, or
// one that the API can't hold, adds no platform. It fails when a record's data isn't a presence, which vexplain checks
// against the type's schema.
//
// The pods of CronJobs come after all others, since the presence keeps the last pod of each CronJob also once it is
// gone: sorted among the rest, they could take every place from the pods that exist.
//
// shortcut: it takes the first maxPods pods and maxRepositories repositories in this order, as a scan reads each pod
// and each repository's login once; take them in the order of the pods' age if a fleet's images show such a pick
// failing to pull.
func readPresence(inputs []collector.Input, cluster string) (presenceOf, error) {
	repositories := map[string]bool{}
	own := map[string]bool{}
	pods := map[podRef]bool{} // whether the pod is a CronJob's
	platforms := map[string]bool{}
	for _, in := range inputs {
		if in.Type != evidence.TypePresence {
			continue
		}
		var presence evidence.Presence
		if err := json.Unmarshal(in.Data, &presence); err != nil {
			return presenceOf{}, errors.New("an input of the presence type isn't a presence")
		}
		if presence.DigestKind == evidence.DigestKindImageID || presence.DigestKind == evidence.DigestKindReference {
			continue
		}
		for _, repository := range presence.Repositories {
			repositories[repository] = true
			if in.Cluster == cluster {
				own[repository] = true
			}
		}
		for _, workload := range presence.Workloads {
			cronJob := workload.APIGroup == "batch" && workload.Kind == "CronJob"
			for _, pod := range workload.Pods {
				if in.Cluster == cluster {
					pods[podRef{workload.Namespace, pod.Name}] = cronJob
				}
				if validPlatform(pod.Platform) {
					platforms[pod.Platform] = true
				}
			}
		}
	}
	found := presenceOf{
		repositories: slices.Sorted(maps.Keys(repositories)), platforms: slices.Sorted(maps.Keys(platforms)),
		own: slices.Sorted(maps.Keys(own)),
		pods: slices.SortedFunc(maps.Keys(pods), func(a, b podRef) int {
			if pods[a] != pods[b] {
				if pods[a] {
					return 1
				}
				return -1
			}
			return strings.Compare(a.namespace+"/"+a.name, b.namespace+"/"+b.name)
		}),
	}
	found.repositories = found.repositories[:min(len(found.repositories), maxRepositories)]
	found.own = found.own[:min(len(found.own), maxRepositories)]
	found.pods = found.pods[:min(len(found.pods), maxPods)]
	return found, nil
}

// validPlatform reports whether platform is one that the API holds: os/architecture[/variant].
func validPlatform(platform string) bool {
	return platform != "" && len(platform) <= maxPlatformLength && platformPattern.MatchString(platform)
}
