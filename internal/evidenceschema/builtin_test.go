package evidenceschema_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/evidenceschema"
)

// builtInSchemas returns the schema files of the types that vexplain ships: the SDK's and each collector's.
func builtInSchemas(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"../../sdk/evidence/schemas/*.json", "../../collectors/*/internal/*/schema/*.json"} {
		found, err := filepath.Glob(pattern)
		require.NoError(t, err)
		files = append(files, found...)
	}
	require.Len(t, files, 7)
	return files
}

// shownByDefault says whether kubectl prints the field without -o wide.
func shownByDefault(f evidenceschema.Field) bool {
	return (f.Form == evidenceschema.One || f.Form == evidenceschema.JSON) && !f.Wide
}

func TestTheBuiltInTypesHaveShortColumns(t *testing.T) {
	// The columns that every list of entries has first, whose titles a field's can't take.
	fixed := []string{"Name", "Subject", "Resources", "State", "Coverage", "Age"}
	for _, file := range builtInSchemas(t) {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		tb, err := evidenceschema.TableOf([][]byte{raw}, evidenceschema.MarksIn(raw))
		require.NoError(t, err, file)
		seen := map[string]string{}
		for _, name := range fixed {
			seen[strings.ToUpper(name)] = name
		}
		for _, l := range tb.Lists {
			for _, f := range l.Fields {
				if shownByDefault(f) {
					require.NotEmpty(t, f.Title, "%s: %s", file, f.Path)
					require.LessOrEqual(t, len(f.Title), 20, "%s: %s", file, f.Path)
				}
				// A wide field's title counts too: with -o wide it is a header beside the others.
				if f.Title == "" {
					continue
				}
				other, taken := seen[strings.ToUpper(f.Title)]
				require.False(t, taken, "%s: %s has the title %q, as %s does", file, f.Path, f.Title, other)
				seen[strings.ToUpper(f.Title)] = f.Path
			}
		}
		// kubectl prints the fields of a list and of every list it lies in.
		for i, l := range tb.Lists[1:] {
			shown := 0
			for j := i + 1; j >= 0; j = tb.Lists[j].Within {
				for _, f := range tb.Lists[j].Fields {
					if shownByDefault(f) {
						shown++
					}
				}
			}
			require.LessOrEqual(t, shown, 9, "%s: %s shows %d columns", file, l.Path, shown)
		}
		if strings.Contains(file, "vulnerable-packages") {
			var titles []string
			for _, f := range fieldsOf(tb, "vulnerabilities") {
				if shownByDefault(f) {
					titles = append(titles, f.Title)
				}
			}
			require.ElementsMatch(t, []string{"CVE", "Package", "Version", "Severity", "Fix", "Fixed in", "Exploited",
				"EPSS per mille"}, titles)
			since := fieldsOf(tb, "vulnerabilities")["vulnerabilities.knownExploitedSince"]
			require.Equal(t, "Exploited since", since.Title)
			require.True(t, since.Wide)
		}
	}
}
