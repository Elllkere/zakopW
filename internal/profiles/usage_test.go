package profiles

import "testing"

func TestUsage(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   Usage
	}{
		{" UPLOAD= 7; Download = 9; Total=0; expire=1800000000;", Usage{HasUsed: true, HasTotal: true, HasExpiry: true, Used: 16, Expires: 1800000000}},
		{"download=3; total=100;expire=0", Usage{HasTotal: true, Total: 100, HasExpiry: true}},
		{"upload=18446744073709551615; download=1; total=5; TOTAL=3; expire=253402300800", Usage{}},
		{"upload=2; download=-3; total=none; expire=-1", Usage{}},
		{"upload=0;download=0", Usage{HasUsed: true}},
	} {
		if got := parseUsage([]string{tc.header}); got != tc.want {
			t.Fatal(got)
		}
	}
	if parseUsage([]string{"total=1", "total=2"}) != (Usage{}) {
		t.Fatal("ambiguous headers")
	}
}
