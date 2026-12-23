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

// Command apiserver is vexplain's aggregated API server, one binary in two modes: --mode=spoke serves
// cluster.vexplain.bedag.ch, and --mode=hub fleet.vexplain.bedag.ch, each from the SQLite database at --sqlite-path. The
// hub keeps what can't be rebuilt in the SQLite database at --kept-sqlite-path, and its evidence as rows, which it makes
// again whenever they are lost, in the SQLite file at --rows-sqlite-path.
package main

import (
	"errors"
	"flag"

	"github.com/spf13/pflag"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/klog/v2"

	"github.com/bedag/vexplain/internal/apiserver/server"
)

func main() {
	options := server.NewOptions()
	options.AddFlags(pflag.CommandLine)
	logFlags := flag.NewFlagSet("klog", flag.ExitOnError)
	klog.InitFlags(logFlags)
	pflag.CommandLine.AddGoFlagSet(logFlags)
	pflag.Parse()

	err := errors.Join(options.Validate()...)
	if err == nil {
		err = options.Run(genericapiserver.SetupSignalContext())
	}
	if err != nil {
		klog.ErrorS(err, "The API server stopped")
		klog.FlushAndExit(klog.ExitFlushTimeout, 1)
	}
}
