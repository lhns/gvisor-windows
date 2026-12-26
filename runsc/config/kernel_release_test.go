package config

import "testing"

func TestValidateKernelRelease(t *testing.T) {
	for _, v := range []string{"", "6.6.0", "4.19.123"} {
		if err := validateKernelRelease(v); err != nil {
			t.Errorf("validateKernelRelease(%q) = %v, want nil", v, err)
		}
	}
	long := "1.1." + string(make([]byte, 0))
	for i := 0; i < 60; i++ {
		long += "1"
	}
	for _, v := range []string{"6.6", "6.6.0-x", "v6.6.0", "6.6.0\n", "6..0", long} {
		if err := validateKernelRelease(v); err == nil {
			t.Errorf("validateKernelRelease(%q) = nil, want error", v)
		}
	}
}
