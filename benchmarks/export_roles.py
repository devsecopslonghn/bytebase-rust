"""Export the pinned Go store's role catalog and permission sets."""
import argparse
import json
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
	catalog := []map[string]string{}
	for _, r := range store.PredefinedRoles {
		perms := []string{}
		for p, enabled := range r.Permissions {
			if enabled {
				perms = append(perms, string(p))
			}
		}
		sort.Strings(perms)
		roles[r.ResourceID] = perms
		catalog = append(catalog, map[string]string{"id": r.ResourceID, "title": r.Name, "description": r.Description})
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	if err := e.Encode(map[string]any{"permissions": roles, "roles": catalog}); err != nil {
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
    data=json.loads(output)
    permissions=(source/'backend/common/permission/permission.yaml').read_text().splitlines()
    assert permissions[0]=='permissions:'
    assert all(not line.strip() or line.startswith('  - bb.') for line in permissions[1:])
    names=[line.strip()[2:] for line in permissions[1:] if line.strip()]
    for name,values in [('roles',data['permissions']),('role-catalog',data['roles']),('permissions',names)]:
        path=Path('resources')/(name+'.json')
        encoded=(json.dumps(values,indent=2,ensure_ascii=False)+'\n').encode()
        if args.check:
            assert path.read_bytes()==encoded, name+' drift'
        else:
            path.write_bytes(encoded)


if __name__ == '__main__':
    main()
