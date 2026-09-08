package main

import "testing"

func TestPortPrecedence(t *testing.T) {
	for _, tc := range []struct {
		configured, argument int
		explicit             bool
		want                 int
	}{
		{16869, 16869, false, 16869}, {7443, 16869, false, 7443}, {7443, 9001, true, 9001}, {7443, 16869, true, 16869},
	} {
		got, err := resolvePort(tc.configured, tc.argument, tc.explicit)
		if err != nil || got != tc.want {
			t.Fatalf("%+v: got %d, %v", tc, got, err)
		}
	}
	for _, port := range []int{-1, 0, 65536} {
		if _, err := resolvePort(16869, port, true); err == nil {
			t.Fatal("accepted invalid port")
		}
	}
}
