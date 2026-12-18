package main

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestWindowsIconSysoResources(t *testing.T) {
	cases := []struct {
		file    string
		machine uint16
	}{
		{"rsrc_windows_amd64.syso", 0x8664},
		{"rsrc_windows_arm64.syso", 0xAA64},
	}

	for _, tc := range cases {
		data, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatalf("read %s: %v", tc.file, err)
		}
		if len(data) < 60+32 {
			t.Fatalf("%s too small: %d bytes", tc.file, len(data))
		}
		if got := binary.LittleEndian.Uint16(data[0:2]); got != tc.machine {
			t.Fatalf("%s machine = 0x%x, want 0x%x", tc.file, got, tc.machine)
		}
		if got := string(data[20:25]); got != ".rsrc" {
			t.Fatalf("%s section name = %q, want .rsrc", tc.file, got)
		}
		// Root resource directory starts at offset 60; verify RT_ICON (3) and RT_GROUP_ICON (14).
		rsrc := data[60:]
		idEntries := binary.LittleEndian.Uint16(rsrc[14:16])
		if idEntries != 2 {
			t.Fatalf("%s root id entries = %d, want 2", tc.file, idEntries)
		}
		if got := binary.LittleEndian.Uint32(rsrc[16:20]); got != 3 {
			t.Fatalf("%s first resource type = %d, want 3 (RT_ICON)", tc.file, got)
		}
		if got := binary.LittleEndian.Uint32(rsrc[24:28]); got != 14 {
			t.Fatalf("%s second resource type = %d, want 14 (RT_GROUP_ICON)", tc.file, got)
		}
	}
}
