//go:build unix && !darwin && !linux

package fsroot

// Other Unix systems are outside the estate platform matrix; refuse rather
// than guess.
func checkFSType(r *Root, opts Options) error { return ErrFSType }

func checkFSTypeFD(fd int, opts Options) error { return ErrFSType }
