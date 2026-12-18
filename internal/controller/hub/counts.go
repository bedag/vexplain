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

package hub

import (
	"sync"

	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
)

// Counted is what the series of the results tell apart.
type Counted struct {
	Cluster string // the resource's
	Outcome fleetv1alpha1.Outcome
	Rule    string // the rule that the result names, "" for none
	Urgency string // the value of fleetv1alpha1.LabelNeedsAction, "" without it
}

// counts holds how many results say the same, for each playbook, and what each subject adds to it. Its zero value
// holds nothing. The runs of many subjects hold their parts at once, and a scrape reads the sums.
type counts struct {
	mu        sync.Mutex
	playbooks map[string]*playbookCounts
}

// playbookCounts keeps the sums beside the subjects' parts, so that a scrape adds nothing up.
type playbookCounts struct {
	sums     map[Counted]int
	subjects map[playbook.Ref]map[Counted]int
}

// hold counts held as all the results of the playbook name about subject, in place of what they were.
func (c *counts) hold(name string, subject playbook.Ref, held []fleetv1alpha1.Result) {
	part := map[Counted]int{}
	for _, r := range held {
		part[Counted{
			Cluster: ptr.Deref(r.Resource.Cluster, ""), Outcome: r.Outcome, Rule: ptr.Deref(r.Rule, ""),
			Urgency: r.Labels[fleetv1alpha1.LabelNeedsAction],
		}]++
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.playbooks == nil {
		c.playbooks = map[string]*playbookCounts{}
	}
	p := c.playbooks[name]
	if p == nil {
		p = &playbookCounts{sums: map[Counted]int{}, subjects: map[playbook.Ref]map[Counted]int{}}
		c.playbooks[name] = p
	}
	for k, n := range p.subjects[subject] {
		if p.sums[k] -= n; p.sums[k] == 0 {
			delete(p.sums, k)
		}
	}
	for k, n := range part {
		p.sums[k] += n
	}
	if len(part) == 0 {
		delete(p.subjects, subject)
	} else {
		p.subjects[subject] = part
	}
}

// drop forgets the playbook name.
func (c *counts) drop(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.playbooks, name)
}
