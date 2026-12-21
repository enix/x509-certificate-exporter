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

// ErrOutsideMounts identifies a link rejected during resolution or opening.
var ErrOutsideMounts = errors.New("outside the configured mounts")

// Mounts indexes host paths and their local mount points. The zero value
// leaves paths unchanged.
type Mounts struct {
	host, local prefixes
	cwd         string
	initErr     error
}

type prefixes map[string]string

// NewMounts builds a reusable index. The first mount of a host directory
// wins for absolute symlink targets, but all its aliases map back to it.
func NewMounts(mappings []PathMapping) Mounts {
	return newMounts(mappings, false)
}

func newMounts(mappings []PathMapping, relativePatterns bool) Mounts {
	if len(mappings) == 0 {
		return Mounts{}
	}
	m := Mounts{host: make(prefixes), local: make(prefixes)}
	for _, mapping := range mappings {
		if mapping.To == "" {
			continue
		}
		to, from := path.Clean(filepath.ToSlash(mapping.To)), path.Clean(filepath.ToSlash(mapping.From))
		if (relativePatterns || !path.IsAbs(to)) && m.cwd == "" {
			// Compare relative patterns and mount points in the same
			// coordinate system, leaving the watched labels unchanged.
			cwd, err := os.Getwd()
			if err != nil {
				return Mounts{initErr: err}
			}
			m.cwd = filepath.ToSlash(cwd)
		}
		to = m.localPath(to)
		m.local[to] = from
		if path.IsAbs(from) && m.host[from] == "" {
			m.host[from] = to
		}
	}
	return m
}

func (m Mounts) localPath(name string) string {
	if m.cwd != "" && !path.IsAbs(name) {
		return path.Join(m.cwd, name)
	}
	return name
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
	if m.initErr != nil {
		return nil, m.initErr
	}
	name = m.localPath(name)
	if root, _ := m.local.lookup(name); root != "" {
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return nil, err
		}
		f, err := os.OpenInRoot(root, rel)
		// Go keeps os.errPathEscapes private. This comparison affects
		// diagnostics only. Never retry a failed anchored open.
		var pe *fs.PathError
		if errors.As(err, &pe) && pe.Err.Error() == "path escapes from parent" {
			return nil, fmt.Errorf("%w: %w", ErrOutsideMounts, err)
		}
		return f, err
	}
	return os.Open(name)
}

// cleanTarget removes redundant separators and single dots. Unlike
// path.Clean it keeps parent components after links, and a final separator
// still requires a directory.
func cleanTarget(target string) string {
	absolute := path.IsAbs(target)
	requireDir := strings.HasSuffix(target, "/") || strings.HasSuffix(target, "/.")
	parts := strings.Split(target, "/")
	kept := parts[:0]
	for _, part := range parts {
		if part != "" && part != "." {
			kept = append(kept, part)
		}
	}
	name := strings.Join(kept, "/")
	if requireDir && name != "" {
		name += "/"
	}
	if absolute {
		return "/" + name
	}
	return name
}

func (m Mounts) linkTarget(dir, target string) (string, error) {
	target = cleanTarget(filepath.ToSlash(target))
	var alias, host string
	if !filepath.IsAbs(target) {
		// Adjacent host directories can be mounted at unrelated local
		// paths. Only consume leading parents here. A later ".." may
		// refer to the parent of an as-yet unresolved directory link.
		alias, host = m.local.lookup(dir)
		if path.IsAbs(host) {
			dir = path.Join(host, dir[len(alias):])
		}
		for strings.HasPrefix(target, "../") {
			dir = path.Dir(dir)
			target = target[3:]
		}
		if target == ".." {
			target = path.Dir(dir)
		} else {
			target = strings.TrimSuffix(dir, "/") + "/" + target
		}
		if !path.IsAbs(host) {
			return target, nil
		}
	}
	if from, to := m.host.lookup(target); from != "" {
		if from == host {
			to = alias
		}
		name := strings.TrimSuffix(to, "/") + "/" + strings.TrimPrefix(target[len(from):], "/")
		if selected, _ := m.local.lookup(name); host != "" && selected != to {
			return "", fmt.Errorf("resolved target %q is %w", target, ErrOutsideMounts)
		}
		return name, nil
	}
	if host != "" {
		// A host-relative target must never fall back to a similarly
		// named local mount.
		return "", fmt.Errorf("resolved target %q is %w", target, ErrOutsideMounts)
	}
	return target, nil
}

func (w *walker) resolveTarget(link, target string) (string, fs.FileInfo, error) {
	if len(w.opts.PathMappings) == 0 {
		// Let Stat and Open resolve ".." after any intermediate links.
		// A trailing slash or "/." must still require a directory.
		name := filepath.ToSlash(target)
		if !filepath.IsAbs(target) {
			dir, _ := path.Split(link)
			name = dir + name
		}
		if w.opts.FS != nil {
			// Virtual filesystems expect canonical names, including for
			// directory cycle detection when there are no inode identities.
			name = path.Clean(name)
		}
		info, err := w.fsys.Stat(name)
		return name, info, err
	}
	name, err := w.mounts.linkTarget(path.Dir(w.mounts.localPath(link)), target)
	if err != nil {
		return "", nil, err
	}
	return w.resolveMapped(name)
}

// resolveMapped checks every component below the selected mount, including
// links inside paths such as Kubernetes' ..data/ca.pem. A new absolute link
// may refer to a different declared mount.
func (w *walker) resolveMapped(name string) (string, fs.FileInfo, error) {
	const maxLinks = 40
resolve:
	for range maxLinks {
		mount, _ := w.mounts.local.lookup(name)
		if mount == "" {
			return "", nil, fmt.Errorf("resolved target %q is %w", name, ErrOutsideMounts)
		}
		dir := mount
		rest := name[len(dir):]
		for rest != "" {
			part, tail, more := strings.Cut(rest, "/")
			rest = tail
			switch part {
			case "", ".":
				continue
			case "..":
				if dir != mount && len(w.mounts.local) == 1 {
					dir = path.Dir(dir)
					continue
				}
				// A parent can cross a host mount or lead to a nested one.
				next, err := w.mounts.linkTarget(dir, "../"+rest)
				if err != nil {
					return "", nil, err
				}
				nextMount, _ := w.mounts.local.lookup(next)
				if nextMount == "" {
					return "", nil, fmt.Errorf("resolved target %q is %w", name, ErrOutsideMounts)
				}
				if nextMount != mount {
					mount, dir = nextMount, nextMount
				} else {
					// linkTarget consumes consecutive parents. Retain the
					// common, already resolved prefix on this mount.
					for dir != mount {
						dir = path.Dir(dir)
						if strings.HasPrefix(next, dir+"/") {
							break
						}
					}
				}
				rest = next[len(dir):]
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
				name, err = w.mounts.linkTarget(dir, dest)
				if err == nil && more {
					// Check the link itself first, then select the mount for
					// its full host path, including any nested directory.
					name, err = w.mounts.linkTarget(dir, dest+"/"+rest)
				}
				if err != nil {
					return "", nil, err
				}
				continue resolve
			}
			if !more {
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
