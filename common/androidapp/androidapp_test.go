package androidapp

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testPackagesList = `com.android.chrome 10120 0 /data/user/0/com.android.chrome default:targetSdkVersion=34 3002,3003
com.tencent.mm 10233 0 /data/user/0/com.tencent.mm default:privapp:targetSdkVersion=29 none
com.example.shared 10300 0 /data/user/0/com.example.shared default none
com.example.shared2 10300 0 /data/user/0/com.example.shared2 default none
broken
com.example.bad notanumber 0 /data
`

func testApps(t *testing.T) map[string]uint32 {
	t.Helper()
	apps, err := parsePackages(strings.NewReader(testPackagesList))
	if err != nil {
		t.Fatal(err)
	}
	return apps
}

func TestParsePackages(t *testing.T) {
	want := map[string]uint32{
		"com.android.chrome":  10120,
		"com.tencent.mm":      10233,
		"com.example.shared":  10300,
		"com.example.shared2": 10300,
	}
	if got := testApps(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestListUsers(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"0", "10", "999", "not-a-user"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := listUsers(dir); !reflect.DeepEqual(got, []uint32{0, 10, 999}) {
		t.Fatalf("users = %v", got)
	}
	// without the directory, the first user alone, which every device has
	if got := listUsers(filepath.Join(dir, "missing")); !reflect.DeepEqual(got, []uint32{0}) {
		t.Fatalf("users without the directory = %v", got)
	}
}

func TestSelect(t *testing.T) {
	apps := testApps(t)
	users := []uint32{0, 10}
	for _, c := range []struct {
		name string

		include, exclude []string
		androidUsers     []uint32

		want    Selection
		missing []string
	}{
		{"nothing chosen", nil, nil, nil, Selection{All: true}, nil},
		{
			"include, in every user, a shared ID once",
			[]string{"com.android.chrome", "com.example.shared", "com.example.shared2", "org.missing"},
			nil, nil,
			Selection{Include: []UIDRange{{10120, 10120}, {10300, 10300}, {1010120, 1010120}, {1010300, 1010300}}},
			[]string{"org.missing"},
		},
		{
			"exclude, everything else",
			nil,
			[]string{"com.tencent.mm"},
			nil,
			Selection{All: true, Exclude: []UIDRange{{10233, 10233}, {1010233, 1010233}}},
			nil,
		},
		{
			"users",
			nil, nil,
			[]uint32{10, 0, 11},
			Selection{Include: []UIDRange{{0, 99999}, {1000000, 1199999}}},
			nil,
		},
		{
			"include in some users, exclude there too",
			[]string{"com.android.chrome"},
			[]string{"com.tencent.mm"},
			[]uint32{10},
			Selection{Include: []UIDRange{{1010120, 1010120}}, Exclude: []UIDRange{{1010233, 1010233}}},
			nil,
		},
		{
			"include of nothing installed, nothing chosen",
			[]string{"org.missing"},
			nil, nil,
			Selection{},
			[]string{"org.missing"},
		},
	} {
		got, missing := Select(c.include, c.exclude, c.androidUsers, apps, users)
		if !reflect.DeepEqual(got, c.want) || !reflect.DeepEqual(missing, c.missing) {
			t.Errorf("%s: got %+v missing %v, want %+v missing %v", c.name, got, missing, c.want, c.missing)
		}
	}
}

func TestMergeUIDRanges(t *testing.T) {
	got := MergeUIDRanges([]UIDRange{{20, 30}, {1, 1}, {2, 5}, {25, 40}, {41, 41}, {50, 50}})
	want := []UIDRange{{1, 5}, {20, 41}, {50, 50}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if MergeUIDRanges(nil) != nil {
		t.Fatal("ranges out of nothing")
	}
}

func TestCheck(t *testing.T) {
	if err := Check([]string{"com.android.chrome", "a_b.C9"}, []string{"com.tencent.mm"}, []uint32{0, 10, 42948}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		include []string
		users   []uint32
	}{
		{[]string{""}, nil},
		{[]string{"com.example app"}, nil},
		{[]string{"com.example:remote"}, nil},
		{nil, []uint32{42949}},
	} {
		if Check(c.include, nil, c.users) == nil {
			t.Errorf("%v %v accepted", c.include, c.users)
		}
	}
}
