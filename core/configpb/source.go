package configpb

// ConfigSource identifies a configuration file and its format.
type ConfigSource struct {
	Name   string
	Format string
}

// String reads "name (format)", as log lines show a config source.
func (c *ConfigSource) String() string {
	if c.Format == "" {
		return c.Name
	}
	return c.Name + " (" + c.Format + ")"
}
