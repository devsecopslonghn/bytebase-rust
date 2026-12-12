"""Export the pinned Go store's actual permission sets."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from verify_http import PIN

PROGRAM = r'''
package main

import (
	"encoding/json"
	"github.com/bytebase/bytebase/backend/store"
	"os"
	"sort"
)

func main() {
	roles := map[string][]string{}
	for _, r := range store.PredefinedRoles {
		perms := []string{}
		for p, enabled := range r.Permissions {
			if enabled {
				perms = append(perms, string(p))
			}
		}
		sort.Strings(perms)
		roles[r.ResourceID] = perms
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	if err := e.Encode(roles); err != nil {
		panic(err)
	}
}
'''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--go', default='go')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve()
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == PIN
    subprocess.run(['git', 'diff', '--exit-code', PIN], cwd=source, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        main_file = Path(tmp) / 'main.go'
        main_file.write_text(PROGRAM)
        output = subprocess.check_output([args.go, 'run', '-p=4', '-ldflags=-w -s', main_file], cwd=source)
    path = Path('resources/roles.json')
    if args.check:
        assert path.read_bytes() == output, 'predefined permissions drift'
    else:
        path.write_bytes(output)


if __name__ == '__main__':
    main()
