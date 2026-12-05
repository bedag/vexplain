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
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	inventoryv1alpha1 "github.com/bedag/vexplain/api/inventory/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/evidence"
	"github.com/bedag/vexplain/internal/inventory"
	subjects "github.com/bedag/vexplain/sdk/v1alpha1/subject"
)

// Janitor deletes the evidence about the platform manifests that no facts name any more, with their
// sheets, and the sheets of the playbooks that judge a manifest no more. A manifest's cases go with its
// last sheet: their Assessments, their Ledgers and the outputs of their tool calls (design of the agent
// on image cases, 5.4). Their VexStatements stay, since a review can't be rebuilt. It is a manager.Runnable: at
// once and then every Interval, it lists the subjects of the evidence, and asks the inventory for the
// digests whose facts name each manifest. It lists the sheets of a manifest by its label.
//
// Of a manifest that a digest names, it deletes the sheets of the playbooks that don't judge it, as
// judgesIn says: a playbook that is gone, or whose match no longer selects the labels of a cluster that
// runs it. The assessor deletes them too, as it assesses the manifest; the janitor's rounds find those
// that it doesn't. It reads which playbooks judge, and which clusters run the manifest, after it lists
// the sheets, from the cache that the assessor reads them from: the assessor writes a sheet only for a
// playbook that judges in that cache, so a sheet that the list holds belongs to a playbook that the
// cache holds by then, and a playbook that comes while a round runs keeps its first sheets.
//
// It deletes the evidence about a manifest that no digest names, of every type and source, and its
// sheets, of every playbook, once three things hold:
//   - each round for at least Grace has found the manifest unreferenced
//   - its newest evidence was seen more than Grace ago
//   - no digest names the manifest when the janitor looks once more, just before the delete
//
// A spoke stores evidence before the facts that refer to it, so evidence is unreferenced for a moment
// after it comes, and a collector of another version stores a manifest's evidence anew. These checks
// keep the janitor from deleting such evidence. Evidence about anything but a manifest is left alone.
//
// The janitor remembers in memory since when each manifest is unreferenced. A restart starts every
// grace again, which errs towards keeping the evidence.
//
// The sheets go first, then the evidence: while a sheet can't be deleted, the evidence stays, so
// that the next round tries again. An assessment that was under way can put a sheet back after the
// delete. The assessor then deletes it again, when it sees the evidence gone.
type Janitor struct {
	// Client reads the Playbooks, the OperatorConfig and the Spokes, whose labels of each cluster say which playbooks
	// judge the images that it runs, from the manager's cache. It lists the Assessments of a manifest, and deletes them.
	Client client.Client
	// Store finds the digests whose facts name a manifest, and the clusters that run them.
	Store inventory.Store
	// Evidence keeps the evidence about the manifests, and Verdicts their sheets.
	Evidence evidence.Store
	Verdicts inventory.VerdictsStore
	// Ledgers keeps the ledgers of the cases.
	Ledgers inventory.LedgerStore
	// Interval is the time from the end of one round to the start of the next. It must be positive.
	Interval time.Duration
	// Grace is how long a manifest must be unreferenced, and its evidence stored, before both go. It
	// must be positive.
	Grace time.Duration
	// Clock tells the time. Nil means the real clock.
	Clock clock.PassiveClock

	// unreferencedSince holds, for each manifest that no digest referred to at the last round, the
	// time of the round that first found it so. Only the goroutine of Start uses it.
	unreferencedSince map[string]time.Time
}

// The janitor deletes the Assessments of the manifests that it cleans up.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments,verbs=list;delete

// Start runs a round at once, and then every Interval, until ctx is done.
func (j *Janitor) Start(ctx context.Context) error {
	if j.Interval <= 0 || j.Grace <= 0 {
		return errors.New("the janitor of the evidence needs a positive interval and a positive grace")
	}
	if j.Client == nil {
		return errors.New("the janitor of the evidence needs a client to read the playbooks")
	}
	wait.UntilWithContext(ctx, j.sweep, j.Interval)
	return nil
}

// sweep runs one round: it deletes the sheets of the playbooks that judge a manifest no more, notes
// the manifests that no digest refers to, and deletes the evidence and the sheets of those that have
// been unreferenced for the whole grace.
func (j *Janitor) sweep(ctx context.Context) {
	log := logf.FromContext(ctx).WithName("janitor")
	manifests, err := manifestsWithEvidence(ctx, j.Evidence)
	if err != nil {
		log.Error(err, "Could not list the evidence; the next round tries again")
		return
	}
	if j.unreferencedSince == nil {
		j.unreferencedSince = map[string]time.Time{}
	}
	now := j.now()
	listed := make(map[string]bool, len(manifests))
	for _, manifest := range manifests {
		listed[manifest] = true
		referenced, err := j.referenced(ctx, manifest)
		if err != nil {
			log.Error(err, "Could not find the digests that refer to a manifest; the next round tries again",
				"manifest", manifest)
			continue
		}
		if referenced {
			delete(j.unreferencedSince, manifest)
			if err := j.removeUnjudged(ctx, manifest); err != nil {
				log.Error(err, "Could not delete the sheets of playbooks that judge a manifest no more; the next round tries again",
					"manifest", manifest)
			}
			continue
		}
		since, known := j.unreferencedSince[manifest]
		if !known {
			since = now
			j.unreferencedSince[manifest] = since
		}
		if now.Sub(since) < j.Grace {
			continue
		}
		if err := j.remove(ctx, manifest, now); err != nil {
			log.Error(err, "Could not delete the evidence of a manifest that no digest refers to; the next round tries again",
				"manifest", manifest)
		}
	}
	// Evidence that is gone is forgotten: should it come back, it is unreferenced from then on.
	for manifest := range j.unreferencedSince {
		if !listed[manifest] {
			delete(j.unreferencedSince, manifest)
		}
	}
}

// remove deletes the sheets and then the evidence of manifest, which no digest has referred to for
// the whole grace, unless its newest evidence was seen within the grace, or a digest refers to it now.
func (j *Janitor) remove(ctx context.Context, manifest string, now time.Time) error {
	subject := subjects.Manifest(manifest)
	records, err := j.Evidence.ListBySubject(ctx, subject)
	if err != nil {
		// Evidence that can't be read may come from a newer operator. It says nothing of when it was
		// seen, so it stays.
		return err
	}
	if len(records) == 0 {
		delete(j.unreferencedSince, manifest)
		return nil
	}
	// A collector stores its evidence as soon as it has it, so the time of the evidence is when it was
	// stored, to a few seconds.
	if now.Sub(newestTime(records)) < j.Grace {
		return nil
	}
	referenced, err := j.referenced(ctx, manifest)
	if err != nil {
		return err
	}
	if referenced {
		delete(j.unreferencedSince, manifest)
		return nil
	}
	sheets, err := j.Verdicts.List(ctx, manifest)
	if err != nil {
		return err
	}
	for i := range sheets {
		if err := j.Verdicts.Delete(ctx, manifest, sheets[i].Spec.Playbook); err != nil {
			return err
		}
	}
	if err := j.removeCases(ctx, manifest); err != nil {
		return err
	}
	if err := j.Evidence.DeleteSubject(ctx, subject); err != nil {
		return err
	}
	delete(j.unreferencedSince, manifest)
	logf.FromContext(ctx).WithName("janitor").Info("Deleted the evidence and the sheets of a manifest that no digest refers to",
		"manifest", manifest)
	return nil
}

// judging returns the names of the playbooks that judge the images in presence that the clusters run, as judgesIn
// says, by the labels of each cluster, as judgingLabels gives them.
func (j *Janitor) judging(ctx context.Context, clusters []string) (map[string]bool, error) {
	clusterLabels, clusters, err := judgingLabels(ctx, j.Client, clusters)
	if err != nil {
		return nil, err
	}
	var playbooks configv1alpha1.PlaybookList
	if err := j.Client.List(ctx, &playbooks); err != nil {
		return nil, fmt.Errorf("list the Playbooks: %w", err)
	}
	judging := map[string]bool{}
	for i := range playbooks.Items {
		if judgesIn(&playbooks.Items[i], clusterLabels, clusters) {
			judging[playbooks.Items[i].Name] = true
		}
	}
	return judging, nil
}

// removeUnjudged deletes the sheets of manifest whose playbooks don't judge it, as it reads them, and the clusters that
// run the manifest, once it has listed the sheets.
func (j *Janitor) removeUnjudged(ctx context.Context, manifest string) error {
	sheets, err := j.Verdicts.List(ctx, manifest)
	if err != nil || len(sheets) == 0 {
		return err
	}
	clusters, err := cases.ClustersOf(ctx, j.Store, manifest)
	if err != nil {
		return err
	}
	judging, err := j.judging(ctx, clusters)
	if err != nil {
		return err
	}
	for i := range sheets {
		playbook := sheets[i].Spec.Playbook
		if judging[playbook] {
			continue
		}
		if err := j.Verdicts.Delete(ctx, manifest, playbook); err != nil {
			return err
		}
		logf.FromContext(ctx).WithName("janitor").Info("Deleted the sheet of a playbook that judges the manifest no more",
			"manifest", manifest, "playbook", playbook)
	}
	if slices.ContainsFunc(sheets, func(sheet inventoryv1alpha1.ImageVerdicts) bool { return judging[sheet.Spec.Playbook] }) {
		return nil
	}
	return j.removeCases(ctx, manifest)
}

// removeCases deletes the cases of the manifest, which go with its last sheet: for each Assessment, the outputs of its
// tool calls and its Ledger, and then the Assessment, so that a failure leaves the Assessment that names them for the
// next round. Its VexStatement stays.
func (j *Janitor) removeCases(ctx context.Context, manifest string) error {
	var list triagev1alpha1.AssessmentList
	if err := j.Client.List(ctx, &list, client.MatchingLabels{cases.DigestLabel: cases.Labels("", manifest)[cases.DigestLabel]}); err != nil {
		return fmt.Errorf("list the Assessments of manifest %s: %w", manifest, err)
	}
	for i := range list.Items {
		a := &list.Items[i]
		if digestOfCase(a.Spec.Subject) != manifest {
			continue
		}
		if err := j.Evidence.DeleteSubject(ctx, ledger.SubjectOf(a.Name)); err != nil {
			return err
		}
		if err := j.Ledgers.Delete(ctx, a.Name); err != nil {
			return err
		}
		if err := j.Client.Delete(ctx, a); client.IgnoreNotFound(err) != nil {
			return err
		}
		logf.FromContext(ctx).WithName("janitor").Info("Deleted a case with the last sheet of its manifest",
			"assessment", a.Name)
	}
	return nil
}

// newestTime returns the latest time of the events of records.
func newestTime(records []evidence.Record) time.Time {
	var newest time.Time
	for _, record := range records {
		if at := record.Event.Time(); at.After(newest) {
			newest = at
		}
	}
	return newest
}

// referenced reports whether the facts of a digest name manifest.
func (j *Janitor) referenced(ctx context.Context, manifest string) (bool, error) {
	digests, err := j.Store.ManifestReferences(ctx, manifest)
	return len(digests) > 0, err
}

// now returns the time of the janitor's clock.
func (j *Janitor) now() time.Time {
	if j.Clock == nil {
		return time.Now()
	}
	return j.Clock.Now()
}
