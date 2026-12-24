// Package androidapp tells which user IDs the apps of an Android device run as. It takes root to know.
//
// Android gives every app an app ID, and runs it as the user ID userID*100000+appID in every Android user it is installed
// for.
package androidapp

import (
	"bufio"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

const (
	// UserRange is how many user IDs an Android user has, see UserHandle.PER_USER_RANGE
	UserRange = 100000

	packagesList = "/data/system/packages.list"
	usersDir     = "/data/user"
)

// UIDRange is the user IDs From to To, both included.
type UIDRange struct {
	From, To uint32
}

// Selection is the user IDs that are chosen: those of Include, or every one with All set, less those of Exclude.
type Selection struct {
	All     bool
	Include []UIDRange
	Exclude []UIDRange
}

// Installed returns the app IDs of the packages that are installed, and the Android users there are.
func Installed() (apps map[string]uint32, users []uint32, err error) {
	f, err := os.Open(packagesList)
	if err != nil {
		return nil, nil, errors.New("failed to read the installed apps").Base(err)
	}
	defer f.Close()
	if apps, err = parsePackages(f); err != nil {
		return nil, nil, errors.New("failed to read the installed apps").Base(err)
	}
	return apps, listUsers(usersDir), nil
}

// State returns something that changes when what Installed returns does. packages.list is rewritten as a whole when an app
// is installed, so its size and time tell a change.
func State() string {
	var b strings.Builder
	if fi, err := os.Stat(packagesList); err == nil {
		b.WriteString(fi.ModTime().String())
		b.WriteString(strconv.FormatInt(fi.Size(), 10))
	}
	for _, u := range listUsers(usersDir) {
		b.WriteString(" ")
		b.WriteString(strconv.FormatUint(uint64(u), 10))
	}
	return b.String()
}

// parsePackages reads the app IDs of the packages from packages.list, whose lines start with the name of a
// package and the user ID it has for the first Android user, which is its app ID.
func parsePackages(r io.Reader) (map[string]uint32, error) {
	apps := make(map[string]uint32)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		apps[fields[0]] = uint32(uid) % UserRange
	}
	return apps, scanner.Err()
}

// listUsers returns the Android users there are, as the directories of their data are named.
func listUsers(dir string) []uint32 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []uint32{0}
	}
	var users []uint32
	for _, e := range entries {
		if id, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && id <= (1<<32-1)/UserRange-1 {
			users = append(users, uint32(id))
		}
	}
	if len(users) == 0 {
		users = []uint32{0}
	}
	slices.Sort(users)
	return users
}

// Select works out the user IDs of the packages to include and exclude in androidUsers, or in all of installedUsers without
// those. androidUsers alone chooses every app of theirs, and nothing at all every app there is. It also returns the
// packages that are not installed, which choose nothing until they are.
func Select(include, exclude []string, androidUsers []uint32, apps map[string]uint32, installedUsers []uint32) (Selection, []string) {
	users := installedUsers
	if len(androidUsers) > 0 {
		users = androidUsers
	}
	var missing []string
	uidsOf := func(packages []string) []UIDRange {
		var ranges []UIDRange
		for _, name := range packages {
			appID, ok := apps[name]
			if !ok {
				missing = append(missing, name)
				continue
			}
			for _, user := range users {
				uid := user*UserRange + appID
				ranges = append(ranges, UIDRange{uid, uid})
			}
		}
		return MergeUIDRanges(ranges)
	}

	var s Selection
	switch {
	case len(include) > 0:
		s.Include = uidsOf(include)
	case len(androidUsers) > 0:
		for _, user := range androidUsers {
			s.Include = append(s.Include, UIDRange{user * UserRange, user*UserRange + UserRange - 1})
		}
		s.Include = MergeUIDRanges(s.Include)
	default:
		s.All = true
	}
	s.Exclude = uidsOf(exclude)
	return s, missing
}

// MergeUIDRanges sorts ranges and joins those that overlap or touch.
func MergeUIDRanges(ranges []UIDRange) []UIDRange {
	if len(ranges) == 0 {
		return nil
	}
	slices.SortFunc(ranges, func(a, b UIDRange) int {
		switch {
		case a.From < b.From:
			return -1
		case a.From > b.From:
			return 1
		}
		return 0
	})
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.From <= last.To || r.From == last.To+1 {
			last.To = max(last.To, r.To)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// Check refuses a name that cannot be the one of a package, so that a typo is not taken for an app that
// is not installed, and an Android user whose user IDs would not fit in 32 bits.
func Check(include, exclude []string, users []uint32) error {
	for _, user := range users {
		if user > (1<<32-1)/UserRange-1 {
			return errors.New("invalid Android user ", user)
		}
	}
	for _, name := range slices.Concat(include, exclude) {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool {
			return !(r == '.' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		}) {
			return errors.New("invalid package name ", strconv.Quote(name))
		}
	}
	return nil
}
