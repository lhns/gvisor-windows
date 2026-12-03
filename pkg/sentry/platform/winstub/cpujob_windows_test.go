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
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	pkgcontext "gvisor.dev/gvisor/pkg/context"
)

// TestCPUJobHelper is the process the CPU job tests put into jobs.
func TestCPUJobHelper(t *testing.T) {
	if os.Getenv("WINSTUB_CPUJOB_HELPER") == "" {
		t.Skip("helper process of TestCPUJob")
	}
	time.Sleep(time.Minute)
}

func queryJobRate(t *testing.T, j *cpuJob) jobCPURateControl {
	t.Helper()
	var rc jobCPURateControl
	if err := windows.QueryInformationJobObject(j.h, windows.JobObjectCpuRateControlInformation, uintptr(unsafe.Pointer(&rc)), uint32(unsafe.Sizeof(rc)), nil); err != nil {
		t.Fatalf("QueryInformationJobObject(cpu rate): %v", err)
	}
	return rc
}

func startHelper(t *testing.T) windows.Handle {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCPUJobHelper$")
	cmd.Env = append(os.Environ(), "WINSTUB_CPUJOB_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		cmd.Process.Kill()
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h); cmd.Process.Kill(); cmd.Wait() })
	return h
}

// A process in a parent job goes into a child job with a CPU cap (the Sentry's
// sandbox job above ours), and the cap and later changes of it read back.
func TestCPUJob(t *testing.T) {
	h := startHelper(t)
	parent, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(parent)
	if err := windows.AssignProcessToJobObject(parent, h); err != nil {
		t.Skipf("cannot put the process into a job (it may already be in an unnestable one): %v", err)
	}

	p := &Platform{}
	g, err := p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	child := g.(*cpuJob)
	defer child.Close()
	if err := child.SetLimits(0.5, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := windows.AssignProcessToJobObject(child.h, h); err != nil {
		t.Fatalf("assigning to a child job of the process's job: %v", err)
	}
	rc := queryJobRate(t, child)
	if want := jobRate(0.5, child.hostCPUs); rc.flags != jobCPURateEnable|jobCPURateHardCap || rc.value != want {
		t.Errorf("rate control = %+v, want hard cap %d", rc, want)
	}

	// Changing the limits of a job with processes: a weight, then none.
	if err := child.SetLimits(0, 3, nil); err != nil {
		t.Fatal(err)
	}
	if rc := queryJobRate(t, child); rc.flags != jobCPURateEnable|jobCPURateWeight || rc.value != 3 {
		t.Errorf("rate control with a weight = %+v", rc)
	}
	if err := child.SetLimits(0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if rc := queryJobRate(t, child); rc.flags&jobCPURateHardCap == 0 || rc.value != jobCPURateMaxRate {
		t.Errorf("rate control without limits = %+v, want a hard cap of all CPUs", rc)
	}

	// Assigning it to an unrelated job: only logged, Windows may nest the new job
	// under the process's own.
	other, err := p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	t.Logf("assigning the process to an unrelated job, below a parent job: %v", windows.AssignProcessToJobObject(other.(*cpuJob).h, h))
}

// A process in a job cannot be put into an unrelated job that has processes
// (an empty one is nested below its own, so it is not a barrier): why a stub that
// joined a group is not recycled, and why the Sentry refuses a second group
// itself.
func TestCPUJobUnrelated(t *testing.T) {
	h1, h2 := startHelper(t), startHelper(t)
	p := &Platform{}
	a, err := p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := windows.AssignProcessToJobObject(a.(*cpuJob).h, h1); err != nil {
		t.Skipf("cannot put the process into a job: %v", err)
	}
	if err := windows.AssignProcessToJobObject(b.(*cpuJob).h, h2); err != nil {
		t.Skipf("cannot put the process into a job: %v", err)
	}
	err = windows.AssignProcessToJobObject(b.(*cpuJob).h, h1)
	t.Logf("assigning a process to an unrelated job that has a process: %v", err)
	if err == nil {
		t.Error("assigning a process to an unrelated job with processes succeeded")
	}
}

func TestJobRate(t *testing.T) {
	for _, c := range []struct {
		cores float64
		cpus  int
		want  uint32
	}{{0.5, 4, 1250}, {1.5, 4, 3750}, {4, 4, 10000}, {16, 4, 10000}, {0.0001, 4, 1}, {1, 3, 3333}} {
		if got := jobRate(c.cores, c.cpus); got != c.want {
			t.Errorf("jobRate(%v, %d) = %d, want %d", c.cores, c.cpus, got, c.want)
		}
	}
}

// A stub started by the sandbox (ADR 0040) is in the engine's sandbox job; a
// CPU group's job nests below it, and its hard cap still holds: a busy guest
// loop uses about one core before it joins and 0.5 cores (±10 %) after joining a
// group capped at 0.5 cores (--cpus 0.5).
func TestCPUJobInSandbox(t *testing.T) {
	h := newHarness(t)
	sb := h.p.sandbox
	if !sb.job {
		t.Skipf("the sandbox %s has no job (WINSTUB_SANDBOX_JOB)", sb.variant)
	}
	mm := h.newMM()
	as := mm.as.(*addressSpace)
	if sb.jobH == 0 {
		t.Fatal("the stub was created without the sandbox job")
	}
	isProcessInJob := k32.NewProc("IsProcessInJob")
	inJob := func(job windows.Handle) bool {
		t.Helper()
		var in int32
		if r, _, err := isProcessInJob.Call(as.h, uintptr(job), uintptr(unsafe.Pointer(&in))); r == 0 {
			t.Fatalf("IsProcessInJob: %v", err)
		}
		return in != 0
	}
	if !inJob(sb.jobH) {
		t.Fatal("the stub is not in the sandbox job")
	}

	// Guest: count rcx down from 2^28, then exit with syscall 39; the harness
	// returns there and the next call starts over.
	a := &asm{base: textBase}
	a.emit(0x48, 0xB9)
	a.emit(le64(1 << 28)...)              // mov rcx, 2^28
	a.emit(0x48, 0xFF, 0xC9)              // dec rcx
	a.emit(0x75, 0xFB)                    // jnz dec
	a.emit(0xB8, 39, 0, 0, 0, 0x0F, 0x05) // mov eax,39; syscall
	h.mapAt(mm, textBase, h.pages(a.b, 1), rx)
	const stack = 0x700000
	h.mapAt(mm, stack, h.pages(nil, 4), rw)
	c := h.p.NewContext(pkgcontext.Background())
	t.Cleanup(c.Release)
	ac := newAC(textBase, stack+4*pageSz-0x100)
	cpu := func() time.Duration {
		var cr, ex, k, u windows.Filetime
		if err := windows.GetProcessTimes(windows.Handle(as.h), &cr, &ex, &k, &u); err != nil {
			t.Fatalf("GetProcessTimes: %v", err)
		}
		ft := func(f windows.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
		return time.Duration((ft(k) + ft(u)) * 100)
	}
	run := func(d time.Duration) {
		t.Helper()
		for w0 := time.Now(); time.Since(w0) < d; {
			ac.StateData().Regs.Rip = textBase
			if nr := h.syscall(c, mm, ac); nr != 39 {
				t.Fatalf("guest returned with syscall %d, want 39", nr)
			}
		}
	}
	// cores runs the loop for 1 s unmeasured (Windows applies a new cap from its
	// next rate interval), then for 6 s, and returns the stub's CPU time per
	// second of the 6 s.
	cores := func() float64 {
		t.Helper()
		run(time.Second)
		c0, w0 := cpu(), time.Now()
		run(6 * time.Second)
		return (cpu() - c0).Seconds() / time.Since(w0).Seconds()
	}

	free := cores()
	t.Logf("uncapped: %.3f cores", free)
	if free < 0.8 {
		t.Fatalf("the loop uses %.3f cores uncapped; it must keep about one core busy to show the cap", free)
	}

	g, err := h.p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if err := g.SetLimits(0.5, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := as.JoinCPUGroup(g); err != nil {
		t.Fatalf("JoinCPUGroup below the sandbox job: %v", err)
	}
	if !inJob(g.(*cpuJob).h) || !inJob(sb.jobH) {
		t.Fatalf("after joining: in the CPU job %v, in the sandbox job %v; want both", inJob(g.(*cpuJob).h), inJob(sb.jobH))
	}
	capped := cores()
	t.Logf("capped at 0.5: %.3f cores", capped)
	if capped < 0.45 || capped > 0.55 {
		t.Errorf("capped at 0.5 cores below the sandbox job: %.3f cores, want 0.45 to 0.55", capped)
	}
}
