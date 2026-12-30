package main

import "testing"

func TestIncrementalResponsesConfig(t *testing.T) {
	for value, want := range map[string]bool{"": false, "invalid": false, "false": false, "true": true} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("INCREMENTAL_RESPONSES", value)
			config := LoadTEEKConfig()
			if config.IncrementalResponses != want {
				t.Fatalf("IncrementalResponses = %v, want %v", config.IncrementalResponses, want)
			}
			if got := NewTEEKWithConfig(config).incrementalResponses; got != want {
				t.Fatalf("TEEK incrementalResponses = %v, want %v", got, want)
			}
		})
	}
}
