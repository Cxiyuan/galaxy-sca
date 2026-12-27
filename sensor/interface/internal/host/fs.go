package host

import "os"

// The package reads kernel and distribution state from /etc, /proc, and /sys.
// Those paths are not configurable at runtime, so the reads go through
// package-level functions that tests can replace with in-memory fixtures. No
// test in this package touches the real host filesystem for these files.
var (
	readFile     = os.ReadFile
	readDirNames = osReadDirNames
)

// osReadDirNames returns the entry names of dir.
func osReadDirNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}
