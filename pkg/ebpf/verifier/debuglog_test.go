package verifier

import (
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/internal/testonly"
	"gvisor.dev/gvisor/pkg/ebpf/maps"
	"gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
)

// TEMP debug: dump the log of the known failures.
func TestDebugLogs(t *testing.T) {
	t.Cleanup(helpers.RegisterTestProtos(testonly.Token{}))
	cases, _ := selftest.Load()
	dir, _ := selftest.Dir()
	known := readKnownFailures(t, dir)
	for _, c := range cases {
		cause, ok := known[c.ID]
		if !ok || !strings.HasPrefix(cause, "bug:equations") && !strings.HasPrefix(cause, "bug:div") && !strings.Contains(c.ID, "copies_in_control") {
			continue
		}
		slots, _ := selftest.Decode(c.Insns)
		insns := make([]linux.EBPFInstruction, len(slots))
		for i, s := range slots {
			insns[i] = linux.EBPFInstruction{Code: s.Code, Registers: s.Dst | s.Src<<4, Offset: s.Off, Immediate: s.Imm}
		}
		ms := make([]maps.Map, len(c.Maps))
		for i, m := range c.Maps {
			ms[i] = &testMap{spec: maps.Spec{Type: linux.BPFMapType(m.Type), KeySize: m.KeySize,
				ValueSize: m.ValueSize, MaxEntries: m.MaxEntries, Flags: m.Flags}}
		}
		req := &Request{Type: linux.BPFProgramType(c.ProgType), ExpectedAttach: linux.BPFAttachType(c.ExpectedAttach),
			Insns: insns, GPL: true, ProgFlags: c.ProgFlags, LogLevel: 2, LogSize: 1 << 22,
			MapByFD: func(fd int32) (maps.Map, error) {
				if fd < 0 || int(fd) >= len(ms) {
					return nil, linuxerr.EBADF
				}
				return ms[fd], nil
			}}
		_, log, err := Verify(req)
		s := string(log)
		if len(s) > 1500 {
			s = s[len(s)-1500:]
		}
		t.Errorf("DBG %s want %s/%d err=%v\n%s\nENDDBG", c.ID, c.Expect, c.Native.Errno, err, s)
	}
}
