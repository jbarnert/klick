package transfer

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// LocalFile is a file on the sender's disk together with the relative path
// under which it will be stored at the receiver.
type LocalFile struct {
	AbsPath string
	RelPath string
	Size    int64
}

// Scan expands files and folders into a flat list. Folders are walked
// recursively; symbolic links and special files inside folders are skipped so
// that a transfer can never leak files from outside the chosen folder.
func Scan(paths []string) ([]LocalFile, error) {
	var out []LocalFile
	topNames := map[string]bool{}

	uniqueTop := func(name string) string {
		cand, n := name, 1
		for topNames[strings.ToLower(cand)] {
			ext := path.Ext(name)
			cand = fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(name, ext), n, ext)
			n++
		}
		topNames[strings.ToLower(cand)] = true
		return cand
	}

	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs) // follows a symlink the user chose explicitly
		if err != nil {
			return nil, err
		}
		name := filepath.Base(abs)
		if name == "." || name == string(filepath.Separator) || name == "" {
			name = "folder"
		}
		switch {
		case info.Mode().IsRegular():
			out = append(out, LocalFile{AbsPath: abs, RelPath: uniqueTop(name), Size: info.Size()})
		case info.IsDir():
			top := uniqueTop(name)
			err := filepath.WalkDir(abs, func(fp string, d fs.DirEntry, err error) error {
				if err != nil {
					if fp == abs {
						return err
					}
					return nil // unreadable entry: skip
				}
				if !d.Type().IsRegular() {
					return nil
				}
				fi, err := d.Info()
				if err != nil {
					return nil
				}
				rel, err := filepath.Rel(abs, fp)
				if err != nil {
					return nil
				}
				out = append(out, LocalFile{AbsPath: fp, RelPath: top + "/" + filepath.ToSlash(rel), Size: fi.Size()})
				if len(out) > MaxFiles {
					return fmt.Errorf("too many files (limit %d)", MaxFiles)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%s is not a regular file or folder", p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("nothing to send")
	}
	if len(out) > MaxFiles {
		return nil, fmt.Errorf("too many files (limit %d)", MaxFiles)
	}
	return out, nil
}
