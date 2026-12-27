package verifier

import "fmt"

// TEMP debug hook.
var debugHook func(e *env)

func dbgScalar(s *scalar) string {
	return fmt.Sprintf("[%d,+%d]/%#x;%#x", int64(s.r64.base), s.r64.size, s.varOff.Value, s.varOff.Mask)
}

func dbgState(e *env) {
	st := e.curState
	e.log.printf("DBGSTATE insn %d\n", e.insnIdx)
	for i := 0; i < 10; i++ {
		r := &st.regs()[i]
		if r.typ == scalarValue {
			e.log.printf("  r%d=%s", i, dbgScalar(&r.scalar))
		} else if r.typ != notInit {
			e.log.printf("  r%d=ptr%d", i, r.typ)
		}
	}
	eqs := &st.equations
	e.log.printf("\n  xregs:")
	for _, x := range eqs.xregEqs {
		e.log.printf(" %d:%d=%d*sym%d%+d", x.xreg>>32, uint32(x.xreg), x.coef, x.sym, int64(x.off))
	}
	e.log.printf("\n  syms:")
	for _, se := range eqs.symEqs {
		if se.isOp() {
			e.log.printf(" sym%d=insn%d(%d*sym%d%+d,%d*sym%d%+d)", se.sym[0], se.insnIdx, se.coef[1], se.sym[1], int64(se.off), se.coef[2], se.sym[2], int64(se.offSrc))
		} else {
			e.log.printf(" sym%d=%d*sym%d%+d*sym%d%+d[i%d]", se.sym[0], se.coef[1], se.sym[1], se.coef[2], int32(se.sym[2]), int64(se.off), se.insnIdx)
		}
	}
	e.log.printf("\n  bounds:")
	for i := range eqs.syms {
		e.log.printf(" sym%d=%s", i, dbgScalar(&eqs.syms[i]))
	}
	e.log.printf("\n")
}
