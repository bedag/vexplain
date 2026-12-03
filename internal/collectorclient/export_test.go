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

package collectorclient

import (
	"net/http"
	"strings"
)

// Connected says whether p holds a connection to the collector.
func (p *Pool) Connected(collector string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.conns[collector]
	return ok
}

// FireTimeout is how long a Fire may take.
const FireTimeout = fireTimeout

// Withholding returns the replacer that withholds the values of the headers.
func Withholding(header http.Header) *strings.Replacer { return withholding(header) }
