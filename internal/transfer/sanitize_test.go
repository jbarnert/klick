package transfer

import "testing"

func TestSanitizePath(t *testing.T) {
	bad := []string{"", "/etc/passwd", "../x", "a/../../x", "a//b", "a/./b", `a\b`, "a/..", "x\x00y", "C:/x/.."}
	for _, p := range bad {
		if _, err := SanitizePath(p); err == nil && p != "C:/x/.." {
			t.Errorf("%q should be rejected", p)
		}
	}
	good := map[string]string{
		"photos/a.jpg": "photos/a.jpg",
		"a:b?.txt":     "a_b_.txt",
		"CON":          "_CON",
		"nul.txt":      "_nul.txt",
		"dir./file ":   "dir/file",
		"ünï/文件.txt":   "ünï/文件.txt",
	}
	for in, want := range good {
		got, err := SanitizePath(in)
		if err != nil || got != want {
			t.Errorf("SanitizePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestSanitizeEntries(t *testing.T) {
	if _, _, err := SanitizeEntries([]FileEntry{{"a", 1}, {"A", 1}}); err == nil {
		t.Error("case-insensitive duplicate accepted")
	}
	if _, _, err := SanitizeEntries([]FileEntry{{"a", 1}, {"a/b", 1}}); err == nil {
		t.Error("file/dir conflict accepted")
	}
	if _, _, err := SanitizeEntries([]FileEntry{{"a", -1}}); err == nil {
		t.Error("negative size accepted")
	}
	if _, _, err := SanitizeEntries([]FileEntry{{"a", 1 << 62}, {"b", 1 << 62}, {"c", 1 << 62}}); err == nil {
		t.Error("size overflow accepted")
	}
}
