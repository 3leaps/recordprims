//go:build recordprims_conformance

package conformance

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/3leaps/recordprims/internal/shape"
	"github.com/3leaps/recordprims/internal/wire"
)

// TestVendoredSchemaNumbersWithinExpCap checks every number in the vendored
// contract schemas against the shape stage's exponent cap: each is admitted
// as a const by the schema compiler, which refuses a number past the cap,
// and an instance spelled the same validates against it.
func TestVendoredSchemaNumbersWithinExpCap(t *testing.T) {
	root := filepath.Join(repoRoot(t), "contract", "crucible", "schemas")
	files, numbers := 0, 0
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".schema.json") {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		n, err := wire.ParseJSON(raw)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		files++
		var walk func(n *wire.Node)
		walk = func(n *wire.Node) {
			switch n.Kind {
			case wire.Number:
				numbers++
				schema := `{"$schema":"https://json-schema.org/draft/2020-12/schema","const":` + n.Token + `}`
				if err := shape.ValidateDocument("const.schema.json", []byte(schema), n); err != nil {
					t.Errorf("%s: number %.40s: %v", p, n.Token, err)
				}
			case wire.Array:
				for _, e := range n.Elems {
					walk(e)
				}
			case wire.Object:
				for _, m := range n.Fields {
					walk(m.Value)
				}
			}
		}
		walk(n)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 || numbers == 0 {
		t.Fatalf("scanned %d vendored schemas and %d numbers", files, numbers)
	}
}
