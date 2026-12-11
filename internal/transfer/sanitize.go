package transfer

import (
	"fmt"
	"math"
	"strings"
)

var windowsReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// SanitizePath validates a relative path received from the network and makes
// every component safe on Windows and Linux. Path traversal ("..", absolute
// paths, backslashes) is rejected outright; merely unsupported characters are
// replaced so that files from one OS can still be stored on the other.
func SanitizePath(p string) (string, error) {
	if p == "" || len(p) > 4096 {
		return "", fmt.Errorf("invalid path length")
	}
	if strings.ContainsRune(p, 0) || strings.ContainsRune(p, '\\') || strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("invalid path %q", p)
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid path %q", p)
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || strings.ContainsRune(`<>:"|?*`, r) {
				return '_'
			}
			return r
		}, seg)
		seg = strings.TrimRight(seg, " .")
		if seg == "" {
			seg = "_"
		}
		base := strings.ToUpper(seg)
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if windowsReserved[base] {
			seg = "_" + seg
		}
		if len(seg) > 255 {
			return "", fmt.Errorf("path component too long")
		}
		parts[i] = seg
	}
	return strings.Join(parts, "/"), nil
}

// SanitizeEntries sanitizes all paths and rejects negative sizes, duplicate
// (case-insensitive) paths and file/directory conflicts. It returns the
// cleaned entries and the total size.
func SanitizeEntries(in []FileEntry) ([]FileEntry, int64, error) {
	if len(in) == 0 {
		return nil, 0, fmt.Errorf("no files")
	}
	if len(in) > MaxFiles {
		return nil, 0, fmt.Errorf("too many files")
	}
	out := make([]FileEntry, len(in))
	seen := make(map[string]bool, len(in))
	var total int64
	for i, f := range in {
		p, err := SanitizePath(f.Path)
		if err != nil {
			return nil, 0, err
		}
		if f.Size < 0 || f.Size > math.MaxInt64-total {
			return nil, 0, fmt.Errorf("invalid size for %q", f.Path)
		}
		total += f.Size
		key := strings.ToLower(p)
		if seen[key] {
			return nil, 0, fmt.Errorf("duplicate path %q", p)
		}
		seen[key] = true
		out[i] = FileEntry{Path: p, Size: f.Size}
	}
	// A path must not be both a file and a directory.
	for _, f := range out {
		parts := strings.Split(strings.ToLower(f.Path), "/")
		for n := 1; n < len(parts); n++ {
			if seen[strings.Join(parts[:n], "/")] {
				return nil, 0, fmt.Errorf("path %q conflicts with a file", f.Path)
			}
		}
	}
	return out, total, nil
}
