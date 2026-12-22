//go:build darwin

package fsroot

import (
	"syscall"
)

// allowedDarwin is the macOS filesystem allowlist (fstypename).
var allowedDarwin = map[string]bool{"apfs": true, "hfs": true}

func checkFSType(r *Root, opts Options) error {
	d, err := r.r.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return checkFSTypeFD(int(d.Fd()), opts)
}

func checkFSTypeFD(fd int, _ Options) error {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &st); err != nil {
		return err
	}
	b := make([]byte, 0, len(st.Fstypename))
	for _, c := range st.Fstypename {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	if !allowedDarwin[string(b)] {
		return ErrFSType
	}
	return nil
}
