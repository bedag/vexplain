# Parked code

This directory holds the triage plane as it was at commit `396aa40`, the last commit where it
compiled: the agent and its commands, the triage API and controllers, the hub's triage files, and
their CRDs, roles, samples and `docs/agent.md`. The paths below `_parked/triage` are the original
ones.

The go tool ignores directories that begin with an underscore, so no build, test, vet or lint run
touches this code, and nothing in `config/` refers to it. It does not compile here: it imports the
data plane that phase 1 removed.

Phase 7 rebuilds the triage plane from its design and takes from here what fits. Nobody maintains
this code until then.
