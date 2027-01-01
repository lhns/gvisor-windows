package elfdata

import (
	"bytes"
	"encoding/binary"
)

// Probe (probe-m6-ddover, never merge): hooks of debugGaps for tools/windows/ddover.
var (
	probeNoPrefilter bool
	probeOverlap     func(syms []debugSym)
	probeNames       map[Range]string
	probeValues      map[Range]uint64
)

// ProbeSym is a symbol of the sorted list at an "overlapping symbols" rejection.
type ProbeSym struct {
	Start, End, Value uint64
	Sec               uint64
	Name              string
}

// ProbeDebugGaps runs DebugGaps with the pre-filter on or off and returns, when the
// file is rejected as overlapping, its sorted symbols.
func ProbeDebugGaps(b []byte, prefilter bool) (gaps []Range, syms []ProbeSym) {
	probeNoPrefilter = !prefilter
	probeNames = map[Range]string{}
	probeValues = map[Range]uint64{}
	probeOverlap = func(l []debugSym) {
		for _, s := range l {
			syms = append(syms, ProbeSym{s.Start, s.End, probeValues[s.Range], s.sec, probeNames[s.Range]})
		}
	}
	defer func() { probeNoPrefilter, probeOverlap, probeNames, probeValues = false, nil, nil, nil }()
	return DebugGaps(bytes.NewReader(b), int64(len(b))), syms
}

// ProbeRefusals returns every counter of RefusalCount with a value.
func ProbeRefusals() map[string]int64 {
	out := map[string]int64{}
	refusals.Range(func(k, v any) bool {
		out[k.(string)] = RefusalCount(k.(string))
		return true
	})
	return out
}

func probeStrtab(b []byte, shoff, shnum, link uint64) []byte {
	if probeNames == nil || link >= shnum {
		return nil
	}
	le := binary.LittleEndian
	s := b[shoff+link*shentSize:]
	off, sz := le.Uint64(s[24:]), le.Uint64(s[32:])
	if off > uint64(len(b)) || sz > uint64(len(b))-off {
		return nil
	}
	return b[off : off+sz]
}

func probeName(r Range, strtab []byte, nameIdx, value uint64) {
	if probeNames == nil {
		return
	}
	if _, ok := probeNames[r]; ok {
		return
	}
	name := ""
	if nameIdx < uint64(len(strtab)) {
		nm, _, _ := bytes.Cut(strtab[nameIdx:], []byte{0})
		name = string(nm)
	}
	probeNames[r] = name
	probeValues[r] = value
}
