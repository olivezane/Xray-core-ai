package tun

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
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
	apps, err := parsePackagesList(strings.NewReader(testPackagesList))
	if err != nil {
		t.Fatal(err)
	}
	return apps
}

func TestParsePackagesList(t *testing.T) {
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

func TestAndroidUsers(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"0", "10", "999", "not-a-user"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := androidUsers(dir); !reflect.DeepEqual(got, []uint32{0, 10, 999}) {
		t.Fatalf("users = %v", got)
	}
	// without the directory, the first user alone, which every device has
	if got := androidUsers(filepath.Join(dir, "missing")); !reflect.DeepEqual(got, []uint32{0}) {
		t.Fatalf("users without the directory = %v", got)
	}
}

func TestBuildAndroidSelection(t *testing.T) {
	apps := testApps(t)
	users := []uint32{0, 10}
	for _, c := range []struct {
		name    string
		config  *Config
		want    androidSelection
		missing []string
	}{
		{"nothing chosen", &Config{}, androidSelection{all: true}, nil},
		{
			"include, in every user, a shared ID once",
			&Config{AutoSystemIncludePackage: []string{"com.android.chrome", "com.example.shared", "com.example.shared2", "org.missing"}},
			androidSelection{include: []uidRange{{10120, 10120}, {10300, 10300}, {1010120, 1010120}, {1010300, 1010300}}},
			[]string{"org.missing"},
		},
		{
			"exclude, everything else",
			&Config{AutoSystemExcludePackage: []string{"com.tencent.mm"}},
			androidSelection{all: true, exclude: []uidRange{{10233, 10233}, {1010233, 1010233}}},
			nil,
		},
		{
			"users",
			&Config{AutoSystemAndroidUser: []uint32{10, 0, 11}},
			androidSelection{include: []uidRange{{0, 99999}, {1000000, 1199999}}},
			nil,
		},
		{
			"include in some users, exclude there too",
			&Config{AutoSystemAndroidUser: []uint32{10}, AutoSystemIncludePackage: []string{"com.android.chrome"}, AutoSystemExcludePackage: []string{"com.tencent.mm"}},
			androidSelection{include: []uidRange{{1010120, 1010120}}, exclude: []uidRange{{1010233, 1010233}}},
			nil,
		},
		{
			"include of nothing installed, nothing chosen",
			&Config{AutoSystemIncludePackage: []string{"org.missing"}},
			androidSelection{},
			[]string{"org.missing"},
		},
	} {
		got, missing := buildAndroidSelection(c.config, apps, users)
		if !reflect.DeepEqual(got, c.want) || !reflect.DeepEqual(missing, c.missing) {
			t.Errorf("%s: got %+v missing %v, want %+v missing %v", c.name, got, missing, c.want, c.missing)
		}
	}
}

func TestMergeUIDRanges(t *testing.T) {
	got := mergeUIDRanges([]uidRange{{20, 30}, {1, 1}, {2, 5}, {25, 40}, {41, 41}, {50, 50}})
	want := []uidRange{{1, 5}, {20, 41}, {50, 50}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if mergeUIDRanges(nil) != nil {
		t.Fatal("ranges out of nothing")
	}
}

func keys(rules []*netlink.Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = ruleKey(r)
	}
	return out
}

func TestAndroidRules(t *testing.T) {
	// what the rules were before apps could be chosen, with the tun excluded
	if got, want := keys(androidRules("tun0", []int{2}, androidSelection{all: true})), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
		"2 9001 table 2022",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("all: got %q, want %q", got, want)
	}

	s := androidSelection{include: []uidRange{{10120, 10120}, {1000000, 1099999}}, exclude: []uidRange{{10233, 10233}}}
	if got, want := keys(androidRules("tun0", []int{2, 10}, s)), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
		"2 9000 uid 10233-10233 goto 9002",
		"2 9001 uid 10120-10120 table 2022",
		"2 9001 uid 1000000-1099999 table 2022",
		"10 9002 nop",
		"10 9000 iif tun0 goto 9002",
		"10 9000 uid 10233-10233 goto 9002",
		"10 9001 uid 10120-10120 table 2022",
		"10 9001 uid 1000000-1099999 table 2022",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("chosen: got %q, want %q", got, want)
	}

	// nothing installed of what is included: no traffic is sent to the table
	if got, want := keys(androidRules("tun0", []int{2}, androidSelection{})), []string{
		"2 9002 nop",
		"2 9000 iif tun0 goto 9002",
	}; !reflect.DeepEqual(got, want) {
		t.Errorf("nothing: got %q, want %q", got, want)
	}
}

// TestOwnAndroidRule checks that every rule the TUN adds, and the single rule of earlier versions, is found again
// as its own as a listing gives it, and that the rules of others are not.
func TestOwnAndroidRule(t *testing.T) {
	s := androidSelection{include: []uidRange{{1, 2}}, exclude: []uidRange{{3, 3}}}
	for _, r := range androidRules("tun0", []int{2, 10}, s) {
		listed := *r
		listed.Type = 0 // not reported back by a listing
		if !ownAndroidRule(&listed) {
			t.Errorf("%s not found as the TUN's own", ruleKey(r))
		}
	}
	old := netlink.NewRule()
	old.Priority, old.Table = 9000, 2022
	if !ownAndroidRule(old) {
		t.Error("the rule of earlier versions not found as the TUN's own")
	}

	for _, change := range []func(*netlink.Rule){
		func(r *netlink.Rule) { r.Priority, r.Table = 9001, 100 },   // another table in the block
		func(r *netlink.Rule) { r.Priority, r.Table = 8999, 2022 },  // the table before the block
		func(r *netlink.Rule) { r.Priority, r.Table = 9003, 2022 },  // and after it
		func(r *netlink.Rule) { r.Priority, r.Goto = 9000, 10000 },  // a goto elsewhere
		func(r *netlink.Rule) { r.Priority, r.Table = 9001, 0 },     // nothing, but not at the end
		func(r *netlink.Rule) { r.Priority, r.Table = 10000, 2022 }, // netd's priorities
	} {
		r := netlink.NewRule()
		change(r)
		if ownAndroidRule(r) {
			t.Errorf("%s found as the TUN's own", ruleKey(r))
		}
	}
}

func TestCheckAndroidApps(t *testing.T) {
	if err := CheckAndroidApps([]string{"com.android.chrome", "a_b.C9"}, []string{"com.tencent.mm"}, []uint32{0, 10, 42948}); err != nil {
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
		if CheckAndroidApps(c.include, nil, c.users) == nil {
			t.Errorf("%v %v accepted", c.include, c.users)
		}
	}
}
