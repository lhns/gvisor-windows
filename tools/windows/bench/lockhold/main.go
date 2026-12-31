// lockhold: priority inversion through a guest lock (windows-profile.yml, appstart-run.ps1 kind busyfair).
// A holder thread takes a mutex and burns a fixed amount of CPU (150 ms alone) inside it, ten times a second at most;
// a waiter thread times how long it takes to get the same mutex. If the stub thread of the holder is starved (or lowered to
// idle priority) by busy neighbours, both the critical section and the wait grow.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"
)

var sink uint64

func spin(n int) {
	x := sink
	for i := 0; i < n; i++ {
		x = x*6364136223846793005 + 1442695040888963407
	}
	sink = x
}

// calibrate returns the iteration count that takes about 150 ms without the lock.
func calibrate() int {
	n := 1 << 24
	for {
		t := time.Now()
		spin(n)
		d := time.Since(t)
		if d > 100*time.Millisecond {
			return int(float64(n) * 0.150 / d.Seconds())
		}
		n *= 2
	}
}

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return -1
	}
	sort.Float64s(v)
	i := int(p * float64(len(v)-1))
	return v[i]
}

func main() {
	secs := 10
	if len(os.Args) > 1 {
		fmt.Sscan(os.Args[1], &secs)
	}
	// Optional 2nd argument: the iteration count of an earlier run (calibration under load would time the load).
	n := 0
	if len(os.Args) > 2 {
		fmt.Sscan(os.Args[2], &n)
	}
	if n <= 0 {
		n = calibrate()
	}
	fmt.Fprintf(os.Stderr, "calib n=%d\n", n)
	var mu sync.Mutex
	var cs, wait []float64
	var rec sync.Mutex
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		runtime.LockOSThread()
		for {
			select {
			case <-stop:
				return
			default:
			}
			mu.Lock()
			t := time.Now()
			spin(n)
			d := time.Since(t)
			mu.Unlock()
			rec.Lock()
			cs = append(cs, float64(d)/1e6)
			rec.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		runtime.LockOSThread()
		for {
			select {
			case <-stop:
				return
			default:
			}
			time.Sleep(5 * time.Millisecond)
			t := time.Now()
			mu.Lock()
			d := time.Since(t)
			mu.Unlock()
			rec.Lock()
			wait = append(wait, float64(d)/1e6)
			rec.Unlock()
		}
	}()
	time.Sleep(time.Duration(secs) * time.Second)
	close(stop)
	wg.Wait()
	fmt.Printf("lockhold cs_ms p50=%.1f p90=%.1f max=%.1f wait_ms p50=%.1f p90=%.1f max=%.1f rounds=%d\n",
		pct(cs, 0.5), pct(cs, 0.9), pct(cs, 1), pct(wait, 0.5), pct(wait, 0.9), pct(wait, 1), len(cs))
}
