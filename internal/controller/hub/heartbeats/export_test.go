package heartbeats

import "context"

// Reconcile writes, or deletes, the heartbeat of the Collector name at once, as the writer's queue does.
func (w *Writer) Reconcile(ctx context.Context, name string) error { return w.reconcile(ctx, name) }
