package ebpf

import (
	goerrors "errors"
	"net/netip"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// prefixKey is a key of a trie in the kernel, where the longest prefix counts.
type prefixKey[K any] interface {
	comparable
	length() uint32
	// covers reports whether everything other stands for is part of what this one does.
	covers(other K) bool
}

func (k addressKey) length() uint32 { return k.PrefixLen }

func (k addressKey) covers(other addressKey) bool {
	return k.PrefixLen <= other.PrefixLen && netip.PrefixFrom(netip.AddrFrom16(k.Addr), int(k.PrefixLen)).Contains(netip.AddrFrom16(other.Addr))
}

func (k userKey) length() uint32 { return k.PrefixLen }

func (k userKey) covers(other userKey) bool {
	return k.PrefixLen <= other.PrefixLen && netip.PrefixFrom(netip.AddrFrom4(k.UID), int(k.PrefixLen)).Contains(netip.AddrFrom4(other.UID))
}

// syncPrefixes makes the trie say what wanted does. has is what it has, and is kept up to date. What is new comes first, so
// that what stays the same is so all the time.
func syncPrefixes[K prefixKey[K]](trie *ebpf.Map, has, wanted map[K]uint8) error {
	put := func(key K, value uint8) error {
		if current, found := has[key]; found && current == value {
			return nil
		}
		if err := trie.Put(key, value); err != nil {
			return err
		}
		has[key] = value
		return nil
	}
	for key, value := range wanted {
		if err := put(key, value); err != nil {
			return err
		}
	}
	for key := range has {
		if _, found := wanted[key]; found {
			continue
		}
		err := trie.Delete(key)
		switch {
		case err == nil, goerrors.Is(err, ebpf.ErrKeyNotExist):
			delete(has, key)
		case goerrors.Is(err, unix.ENOSYS):
			// Before Linux 4.15 nothing can be removed. It gets the value that would count without it.
			if err := put(key, valueWithout(key, wanted)); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

// valueWithout returns what counts for key by the others, 0 if there is nothing.
func valueWithout[K prefixKey[K]](key K, others map[K]uint8) (value uint8) {
	longest := -1
	for other, v := range others {
		if other != key && int(other.length()) > longest && other.covers(key) {
			value, longest = v, int(other.length())
		}
	}
	return value
}
