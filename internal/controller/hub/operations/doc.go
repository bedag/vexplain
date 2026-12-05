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

// Package operations asks the collectors' operations on the hub, one subject at a time: an operation of every subject
// about each subject of its kind that a stream record is about, and any operation about a subject that Ask names, as
// the engine does for a rule's key that has no fresh record. It sends the subject's fresh records of the types that the
// operation consumes as its inputs, checks the answer as a whole, and writes it into the hub API server stamped with
// the digest of its inputs and the collector's feeds, in place of the collector's earlier records of the operation's
// types about the subject. It tells the engine why a record is missing: what the operation waits for, how its last ask
// failed, or that it hasn't answered yet. It keeps the answers current: it asks an answer again at two thirds of its
// maximum age while something needs it, when an input that the operation consumes with Ask or a feed of its collector
// changes, and when either changed while it couldn't hear of it, after a start or while the collector's stream was out
// of reach or missed a change, and deletes the answers that nothing needs.
package operations
