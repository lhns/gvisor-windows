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

// A process in a parent job goes into a child job with a CPU cap (the Sentry's
// sandbox job above ours), the cap reads back, and the process cannot go into
// an unrelated job (why a stub that joined a group is not recycled).
func TestCPUJob(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestCPUJobHelper$")
	cmd.Env = append(os.Environ(), "WINSTUB_CPUJOB_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)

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

	other, err := p.NewCPUGroup()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	err = windows.AssignProcessToJobObject(other.(*cpuJob).h, h)
	if err == nil {
		t.Fatal("assigning a process to an unrelated job succeeded; groups cannot be told apart then")
	}
	t.Logf("assigning to an unrelated job: %v", err)
	if err != windows.ERROR_ACCESS_DENIED {
		t.Errorf("assigning to an unrelated job = %v, want access denied", err)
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
