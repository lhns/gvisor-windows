package verifier

import "fmt"

var dbgLines []string

func dbgf(f string, a ...any) { dbgLines = append(dbgLines, fmt.Sprintf(f, a...)) }
