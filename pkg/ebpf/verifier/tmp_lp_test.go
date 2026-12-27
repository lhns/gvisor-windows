package verifier

import (
	"encoding/base64"
	"strings"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/ebpf/helpers"
	"gvisor.dev/gvisor/pkg/ebpf/internal/testonly"
	"gvisor.dev/gvisor/pkg/ebpf/verifier/selftest"
)

func TestTmpLP(t *testing.T) {
	t.Cleanup(helpers.RegisterTestProtos(testonly.Token{}))
	b, _ := base64.StdEncoding.DecodeString("twcAAAUAAAC3BgAAAAAAADUGBAADAAAAVQYBAAEAAAC3BwAACgAAAAcGAAABAAAABQD7/wAAAAAVBwEACgAAAHmgAAAAAAAAtwAAAAAAAACVAAAAAAAAAA==")
	slots, _ := selftest.Decode(b)
	insns := make([]linux.EBPFInstruction, len(slots))
	for i, s := range slots {
		insns[i] = linux.EBPFInstruction{Code: s.Code, Registers: s.Dst | s.Src<<4, Offset: s.Off, Immediate: s.Imm}
	}
	req := &Request{Type: 6, ExpectedAttach: 37, Insns: insns, GPL: true, LogLevel: 2, LogSize: 1 << 24}
	dbgLines = nil
	_, log, err := Verify(req)
	t.Errorf("TMPLP err=%v\n%s\nDBG\n%s", err, log, strings.Join(dbgLines, "\n"))
}
