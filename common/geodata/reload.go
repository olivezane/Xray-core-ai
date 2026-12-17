package geodata

// ReloadAll rebuilds every IP and domain matcher from the current geodata
// files. It is all or nothing: matchers only switch to the new data once every
// one of them, IP and domain alike, has built from it; if any fails, all of
// them keep the data they had.
func ReloadAll() error {
	return reloadRegistries(IPReg, DomainReg)
}

func reloadRegistries(ip *IPRegistry, domain *DomainRegistry) error {
	// Hold both registries until the commit, so that no matcher is added that
	// was built from the data being replaced. Every caller locks IP first.
	ip.mu.Lock()
	defer ip.mu.Unlock()
	domain.mu.Lock()
	defer domain.mu.Unlock()

	commitIP, err := ip.prepareLocked()
	if err != nil {
		return err
	}
	commitDomain, err := domain.prepareLocked()
	if err != nil {
		return err
	}
	commitIP()
	commitDomain()
	return nil
}
