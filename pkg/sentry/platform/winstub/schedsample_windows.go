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

//go:build windows && amd64

package winstub

import (
	"log"
	"runtime/metrics"
	"time"
)

// Experiment (oom cpu-shares-all A/B): WINSTUB_SCHEDSAMPLE=1 logs the Go
// scheduler's state every second: running goroutines below GOMAXPROCS while
// goroutines are runnable means Ps held by threads in system calls; the
// scheduling latency of the last second shows how long runnable work waited.
func init() {
	// Experiment: WINSTUB_TICKMS=N wakes one goroutine every N ms (a periodic
	// timer, as the debugger loops' 100 ms polls were in sum).
	if n := envInt("WINSTUB_TICKMS", 0); n > 0 {
		go func() {
			for {
				time.Sleep(time.Duration(n) * time.Millisecond)
			}
		}()
	}
	if !envOn("WINSTUB_SCHEDSAMPLE", false) {
		return
	}
	go func() {
		s := []metrics.Sample{
			{Name: "/sched/gomaxprocs:threads"},
			{Name: "/sched/goroutines/running:goroutines"},
			{Name: "/sched/goroutines/runnable:goroutines"},
			{Name: "/sched/goroutines/not-in-go:goroutines"},
			{Name: "/sched/latencies:seconds"},
		}
		var prev []uint64
		for range time.Tick(time.Second) {
			metrics.Read(s)
			h := s[4].Value.Float64Histogram()
			d := make([]uint64, len(h.Counts))
			var n uint64
			for i, c := range h.Counts {
				if i < len(prev) {
					d[i] = c - prev[i]
				} else {
					d[i] = c
				}
				n += d[i]
			}
			prev = append(prev[:0], h.Counts...)
			q := func(f float64) float64 {
				var acc uint64
				for i, c := range d {
					acc += c
					if n > 0 && float64(acc) >= f*float64(n) {
						return h.Buckets[i+1]
					}
				}
				return 0
			}
			log.Printf("schedsample: procs %d running %d runnable %d not-in-go %d; latency n=%d p50 %.3gms p99 %.3gms max %.3gms",
				s[0].Value.Uint64(), s[1].Value.Uint64(), s[2].Value.Uint64(), s[3].Value.Uint64(), n, q(0.5)*1e3, q(0.99)*1e3, q(1)*1e3)
		}
	}()
}
