package main

import (
	"os"
	"slices"
	"testing"
)

func TestLegacyResponseHostsConfig(t *testing.T) {
	for _, tc := range []struct {
		name  string
		set   bool
		value string
		want  []string
	}{
		{"unset", false, "", defaultLegacyResponseHosts},
		{"empty", true, "", nil},
		{"list", true, " Example.com., ,example.org", []string{"example.com", "example.org"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LEGACY_RESPONSE_HOSTS", tc.value) // restores the variable afterwards
			if !tc.set {
				os.Unsetenv("LEGACY_RESPONSE_HOSTS")
			}
			if got := NewTEEKWithConfig(LoadTEEKConfig()).legacyResponseHosts; !slices.Equal(got, tc.want) {
				t.Fatalf("legacyResponseHosts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUsesLegacyResponse(t *testing.T) {
	for host, want := range map[string]bool{
		"facebook.com": true, "www.facebook.com": true, "WWW.Instagram.com.": true,
		"notfacebook.com": false, "facebook.com.example.org": false, "x.com": false, "": false,
	} {
		if got := usesLegacyResponse(host, defaultLegacyResponseHosts); got != want {
			t.Errorf("usesLegacyResponse(%q) = %v, want %v", host, got, want)
		}
	}
}
