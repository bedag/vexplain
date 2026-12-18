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
	"maps"
	"sync"

	"k8s.io/apimachinery/pkg/types"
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
// holds nothing. The runs of many subjects hold their parts at once, the read of a playbook's stored results adds its
// pages meanwhile, and a scrape reads the sums.
type counts struct {
	mu        sync.Mutex
	playbooks map[string]*playbookCounts
}

// stored names the stored results of a Playbook: one created again under its name has others.
type stored struct {
	playbook string
	uid      types.UID
}

// playbookCounts keeps the sums beside the subjects' parts, so that a scrape adds nothing up.
type playbookCounts struct {
	uid      types.UID // of the Playbook whose stored results are read
	whole    bool      // every page of them was added, so that the sums can be told
	sums     map[Counted]int
	subjects map[playbook.Ref]map[Counted]int // from the subject's last run, or else from the pages added
	// held are the subjects that a run held while the read went on: what the run left stored is newer than a page.
	held map[playbook.Ref]bool
}

// expect forgets everything of the playbook, and takes from now on the stored results of s alone.
func (c *counts) expect(s stored) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.playbooks == nil {
		c.playbooks = map[string]*playbookCounts{}
	}
	c.playbooks[s.playbook] = &playbookCounts{uid: s.uid, sums: map[Counted]int{},
		subjects: map[playbook.Ref]map[Counted]int{}, held: map[playbook.Ref]bool{}}
}

// begin forgets what add counted, as the read of the stored results starts, or starts again.
func (c *counts) begin(s stored) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.reading(s); p != nil {
		for subject := range p.subjects {
			if !p.held[subject] {
				p.set(subject, nil)
			}
		}
	}
}

// add counts a page of stored results, but for those about a subject that a run has held.
func (c *counts) add(s stored, page []fleetv1alpha1.Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.reading(s)
	if p == nil {
		return
	}
	for _, r := range page {
		subject := playbook.RefOf(r.Subject)
		if p.held[subject] {
			continue
		}
		if p.subjects[subject] == nil {
			p.subjects[subject] = map[Counted]int{}
		}
		k := countedOf(r)
		p.subjects[subject][k]++
		p.sums[k]++
	}
}

// whole says that every page was added, so that the counts can be told.
func (c *counts) whole(s stored) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.reading(s); p != nil {
		p.whole, p.held = true, nil
	}
}

// readWhole returns the playbooks whose stored results were read whole, whose counts can be told.
func (c *counts) readWhole() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var names []string
	for name, p := range c.playbooks {
		if p.whole {
			names = append(names, name)
		}
	}
	return names
}

// sumsOf returns a copy of the counts of the playbook name.
func (c *counts) sumsOf(name string) map[Counted]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.playbooks[name]; p != nil {
		return maps.Clone(p.sums)
	}
	return nil
}

// reading returns the counts of the playbook of s while its stored results are read; nil once s isn't expected any
// more, or its read is whole. Called with mu held.
func (c *counts) reading(s stored) *playbookCounts {
	if p := c.playbooks[s.playbook]; p != nil && p.uid == s.uid && !p.whole {
		return p
	}
	return nil
}

// hold counts held as all the results of the playbook name about subject, in place of what they were. A hold of a
// playbook that isn't expected, as of a run that ends after DeletePlan, counts nothing. One of a run of the Playbook
// before, which ends after one created again under its name is expected, counts what the run left stored: that is
// what the subject's results are then, and a page can be older.
func (c *counts) hold(name string, subject playbook.Ref, held []fleetv1alpha1.Result) {
	part := map[Counted]int{}
	for _, r := range held {
		part[countedOf(r)]++
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.playbooks[name]
	if p == nil {
		return
	}
	if !p.whole {
		p.held[subject] = true
	}
	p.set(subject, part)
}

// set counts part as what subject adds, in place of what it added; an empty part takes the subject out.
func (p *playbookCounts) set(subject playbook.Ref, part map[Counted]int) {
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

// countedOf returns what the series of r tell.
func countedOf(r fleetv1alpha1.Result) Counted {
	return Counted{Cluster: ptr.Deref(r.Resource.Cluster, ""), Outcome: r.Outcome, Rule: ptr.Deref(r.Rule, ""),
		Urgency: r.Labels[fleetv1alpha1.LabelNeedsAction]}
}

// drop forgets the playbook name.
func (c *counts) drop(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.playbooks, name)
}
