package fileglob

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var errOutsideMounts = errors.New("outside the configured mounts")

// Mounts indexes host paths and their local mount points. The zero value
// leaves paths unchanged.
type Mounts struct {
	host, local prefixes
}

type prefixes map[string]string

// NewMounts builds a reusable index. The first mount of a host directory
// wins for absolute symlink targets, but all its aliases map back to it.
func NewMounts(mappings []PathMapping) Mounts {
	if len(mappings) == 0 {
		return Mounts{}
	}
	m := Mounts{host: make(prefixes), local: make(prefixes)}
	for _, mapping := range mappings {
		if mapping.To == "" {
			continue
		}
		to, from := path.Clean(mapping.To), path.Clean(mapping.From)
		m.local[to] = from
		if path.IsAbs(from) && m.host[from] == "" {
			m.host[from] = to
		}
	}
	return m
}

// lookup returns the longest matching directory and its counterpart.
// Walk up by component without cleaning unresolved links out of the path.
func (p prefixes) lookup(name string) (string, string) {
	if len(p) == 0 {
		return "", ""
	}
	for dir := name; dir != ""; {
		if other, ok := p[dir]; ok {
			return dir, other
		}
		i := strings.LastIndexByte(dir, '/')
		if i < 0 || dir == "/" {
			break
		}
		dir = dir[:max(1, i)]
	}
	return "", ""
}

// Open opens a local path produced by Walk. Anchor mapped reads to the
// mount even if a link changes between discovery and the read. Explicit
// watch paths outside mappings still use ordinary filesystem access.
func (m Mounts) Open(name string) (*os.File, error) {
	if root, _ := m.local.lookup(name); root != "" {
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return nil, err
		}
		return os.OpenInRoot(root, rel)
	}
	return os.Open(name)
}

func (m Mounts) linkTarget(link, target string) string {
	target = filepath.ToSlash(target)
	if !filepath.IsAbs(target) {
		// The parent is already resolved. Only leading dot components
		// can be collapsed before resolving the next directory link.
		dir := path.Dir(link)
		for {
			part, rest, _ := strings.Cut(target, "/")
			switch part {
			case "..":
				dir = path.Dir(dir)
			case "", ".":
			default:
				return dir + "/" + target
			}
			if rest == "" {
				return dir
			}
			target = rest
		}
	}
	if !strings.Contains(target, "/..") {
		target = path.Clean(target)
	}
	if from, to := m.host.lookup(target); from != "" {
		return to + "/" + strings.TrimPrefix(target[len(from):], "/")
	}
	return target
}

func (w *walker) resolveTarget(link, target string) (string, fs.FileInfo, error) {
	if len(w.opts.PathMappings) == 0 {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(link), target)
		}
		name := filepath.ToSlash(filepath.Clean(target))
		info, err := w.fsys.Stat(name)
		return name, info, err
	}
	return w.resolveMapped(w.mounts.linkTarget(link, target))
}

// resolveMapped checks every component below the selected mount, including
// links inside paths such as Kubernetes' ..data/ca.pem. A new absolute link
// may refer to a different declared mount.
func (w *walker) resolveMapped(name string) (string, fs.FileInfo, error) {
	const maxLinks = 40
resolve:
	for range maxLinks {
		dir, _ := w.mounts.local.lookup(name)
		if dir == "" {
			return "", nil, fmt.Errorf("resolved target %q is %w", name, errOutsideMounts)
		}
		rest := name[len(dir):]
		for rest != "" {
			part, tail, _ := strings.Cut(rest, "/")
			rest = tail
			switch part {
			case "", ".":
				continue
			case "..":
				dir = path.Dir(dir)
				if root, _ := w.mounts.local.lookup(dir); root == "" {
					return "", nil, fmt.Errorf("resolved target %q is %w", name, errOutsideMounts)
				}
				continue
			}
			next := path.Join(dir, part)
			info, err := w.fsys.Lstat(next)
			if err != nil {
				return "", nil, err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				dest, err := w.fsys.Readlink(next)
				if err != nil {
					return "", nil, err
				}
				name = w.mounts.linkTarget(next, dest)
				if rest != "" {
					name += "/" + rest
				}
				continue resolve
			}
			if rest == "" {
				return next, info, nil
			}
			if !info.IsDir() {
				return "", nil, fmt.Errorf("%q is not a directory", next)
			}
			dir = next
		}
		info, err := w.fsys.Stat(dir)
		return dir, info, err
	}
	return "", nil, errors.New("too many symbolic links")
}
