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
	"context"
	"encoding/json"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
)

// FireRequest is a run of one of the collector's schedules: the schedule's name, the collector's
// settings, which have passed their checks as for a Watch, and the context.
type FireRequest struct {
	Schedule string
	Settings json.RawMessage
	Context  Context
}

// Firer is a collector with schedules.
//
// Fire runs the schedule that vexplain calls it for, one that the collector declared, and returns
// within 10 seconds. Work that takes longer starts in the background, and reports its outcome through
// the collector's feeds and its records. An error that Fire returns reaches vexplain as an error of
// Watch does.
type Firer interface {
	Fire(ctx context.Context, req FireRequest) error
}

func (s *evidenceServer) Fire(call context.Context, req *collectorv1alpha2.FireRequest) (
	*collectorv1alpha2.FireResponse, error) {
	if s.firer == nil {
		return nil, status.Error(codes.Unimplemented, "the collector has no schedules")
	}
	if !s.schedules[req.GetSchedule()] {
		return nil, status.Errorf(codes.InvalidArgument, "the collector has no schedule %q", req.GetSchedule())
	}
	settings, err := s.settings.accept(req.GetSettings())
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.callContext(call)
	defer cancel(nil)
	err = s.firer.Fire(ctx, FireRequest{
		Schedule: req.GetSchedule(), Settings: settings, Context: contextOf(req.GetContext()),
	})
	if err := callError(ctx, call, err); err != nil {
		return nil, err
	}
	return &collectorv1alpha2.FireResponse{}, nil
}
