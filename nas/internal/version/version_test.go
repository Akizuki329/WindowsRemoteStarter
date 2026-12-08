package version

import "testing"

func TestString(t *testing.T) {
	oldRelease, oldCommit := Release, Commit
	defer func() { Release, Commit = oldRelease, oldCommit }()

	Release, Commit = "V1.3", "20f3c58"
	if got := String(); got != "V1.3-20f3c58" {
		t.Fatalf("String() = %q", got)
	}
	Commit = ""
	if got := String(); got != "V1.3" {
		t.Fatalf("String() without commit = %q", got)
	}
}

func TestReleaseOf(t *testing.T) {
	cases := map[string]string{
		"V1.3-20f3c58": "V1.3",
		"V1.3":         "V1.3",
		"dev":          "dev",
		"":             "",
	}
	for in, want := range cases {
		if got := ReleaseOf(in); got != want {
			t.Errorf("ReleaseOf(%q) = %q, want %q", in, got, want)
		}
	}
}
