package version

import "testing"

func TestSetRelease(t *testing.T) {
	orig := release
	defer func() { release = orig }()

	if got, want := LinuxRelease(), "4.19.0-gvisor"; got != want {
		t.Errorf("default release = %q, want %q", got, want)
	}
	SetRelease("6.6.0")
	if got, want := LinuxRelease(), "6.6.0-gvisor"; got != want {
		t.Errorf("release after SetRelease = %q, want %q", got, want)
	}
}
