package image

import (
	"math"
	"strings"
	"testing"

	"github.com/camilbenameur/sandmeter/internal/layout"
)

func TestFetcherIdentity(t *testing.T) {
	fetch, _, err := layout.ServiceIDs(layout.DefaultIDBase)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		store   *Store
		euid    int
		want    SpawnConfig
		wantErr string
	}{
		{name: "an unprivileged parent keeps its own ids", store: &Store{IDShift: layout.DefaultIDBase}, euid: 1000},
		{
			name:  "root with the default base uses the fetch id of the base",
			store: &Store{IDShift: layout.DefaultIDBase},
			want:  SpawnConfig{UID: fetch, GID: fetch, SetIDs: true},
		},
		{
			name:  "ids that were given are used as they are",
			store: &Store{IDShift: layout.DefaultIDBase, FetchUID: 4242, FetchGID: 4343},
			want:  SpawnConfig{UID: 4242, GID: 4343, SetIDs: true},
		},
		{name: "root with no base and no ids is refused", store: &Store{}, wantErr: "without an id base"},
		{
			// The sum of base and offset would be an id here, but the ids
			// of a sandbox would be ids of the host's own accounts:
			// ServiceIDs refuses it.
			name:    "a base in the host's own ids is refused",
			store:   &Store{IDShift: 7},
			wantErr: "id base 7",
		},
		{
			name:    "a base that leaves no room above the sandbox ids is refused",
			store:   &Store{IDShift: math.MaxUint32 - 10},
			wantErr: "id base",
		},
		{
			name:    "a base from which the sum would wrap around is refused",
			store:   &Store{IDShift: math.MaxUint32 - layout.IDCount + 1},
			wantErr: "id base",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.store.spawnConfigFor(tc.euid)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one that contains %q", err, tc.wantErr)
				}
				if got.SetIDs || got.UID != 0 {
					t.Fatalf("a refused pull still carries ids: %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}
