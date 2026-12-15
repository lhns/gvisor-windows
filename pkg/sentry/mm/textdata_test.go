// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mm

import (
	"testing"

	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// TestExecRoute: the route of each kind of mapping. A translated address space
// (ADR 0049) never takes the lazy route (ADR 0047): the mappings outside the
// translator stay unpatched, anonymous code included, and the translator's own
// text is patched when it is mapped, even when its file is Lazy.
func TestExecRoute(t *testing.T) {
	plain, lazy := &memmap.TextData{}, &memmap.TextData{Lazy: true}
	for _, c := range []struct {
		name                           string
		exec, translated, trText, anon bool
		td                             *memmap.TextData
		want                           execRoute
		shared                         bool
	}{
		{"not executable", false, false, false, true, nil, routeMapFile, false},
		{"not executable, translated", false, true, false, true, nil, routeMapFile, false},
		{"file without text data", true, false, false, false, nil, routeMapFile, false},
		{"file with text data", true, false, false, false, plain, routeText, false},
		{"lazy file", true, false, false, false, lazy, routeLazy, false},
		{"anonymous", true, false, false, true, nil, routeLazy, false},
		{"translated: file", true, true, false, false, nil, routeUnpatched, false},
		{"translated: file with text data", true, true, false, false, plain, routeUnpatched, false},
		{"translated: lazy file", true, true, false, false, lazy, routeUnpatched, false},
		{"translated: anonymous", true, true, false, true, nil, routeUnpatched, false},
		{"translator text", true, true, true, false, nil, routeMapFile, false},
		{"translator text with text data", true, true, true, false, plain, routeText, false},
		{"translator text, lazy file", true, true, true, false, lazy, routeText, false},
		// ADR 0059: a shared mapping runs as the shared memory, whatever its file.
		{"shared", true, false, false, false, nil, routeUnpatched, true},
		{"shared file with text data", true, false, false, false, plain, routeUnpatched, true},
		{"shared lazy file", true, false, false, false, lazy, routeUnpatched, true},
		{"shared, not executable", false, false, false, false, nil, routeMapFile, true},
	} {
		if got := execRouteOf(c.exec, c.translated, c.trText, c.anon, c.shared, c.td); got != c.want {
			t.Errorf("%s: execRouteOf = %d, want %d", c.name, got, c.want)
		}
	}
}
