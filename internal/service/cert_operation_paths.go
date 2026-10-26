package service

import (
	"fmt"
	"os"
	"path/filepath"
)

// resolveCertDirectory accepts missing directories only beneath a real directory.
// Lstat distinguishes a missing path from a dangling link; walking to the nearest
// existing ancestor also catches Windows ENOENT errors below regular files.
func resolveCertDirectory(dir string) (resolved string, exists bool, err error) {
	dir = filepath.Clean(dir)
	if !filepath.IsAbs(dir) {
		return "", false, fmt.Errorf("证书目录必须是绝对路径: %s", dir)
	}
	current := dir
	var missing []string
	for {
		_, statErr := os.Lstat(current)
		if statErr == nil {
			resolved, err = filepath.EvalSymlinks(current)
			if err != nil {
				return "", false, err
			}
			info, statErr := os.Stat(resolved)
			if statErr != nil {
				return "", false, statErr
			}
			if !info.IsDir() {
				return "", false, fmt.Errorf("证书路径或父路径不是目录: %s", current)
			}
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return resolved, len(missing) == 0, nil
		}
		if !os.IsNotExist(statErr) {
			return "", false, statErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", false, statErr
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
}

// Stored paths are canonical, but existing directories may still have aliases
// (junctions, bind mounts, or Windows case variants). Compare filesystem identity
// instead of folding case, which would conflate distinct case-sensitive paths.
func sameCertDirectory(left, right string) bool {
	if filepath.Clean(left) == filepath.Clean(right) {
		return true
	}
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	return leftErr == nil && rightErr == nil && leftInfo.IsDir() && rightInfo.IsDir() && os.SameFile(leftInfo, rightInfo)
}
