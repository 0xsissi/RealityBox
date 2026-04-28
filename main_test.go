package main

import "testing"

func TestParseOutputValueFindsKeyAfterProgressText(t *testing.T) {
	output := "100 23.2M 0 0 --:-SB_PUBLIC_KEY=P8mYqtXRU0zSoID0ypfeZGp42uJazZ2ppM6KbvsiBiQ\nSB_CONFIG=/etc/sing-box/config.json"
	got := parseOutputValue(output, "SB_PUBLIC_KEY")
	want := "P8mYqtXRU0zSoID0ypfeZGp42uJazZ2ppM6KbvsiBiQ"
	if got != want {
		t.Fatalf("parseOutputValue() = %q, want %q", got, want)
	}
}
