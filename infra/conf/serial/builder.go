package serial

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	creflect "github.com/xtls/xray-core/common/reflect"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/infra/conf"
	json_reader "github.com/xtls/xray-core/infra/conf/json"
	"github.com/xtls/xray-core/infra/conf/source"
)

// UseStrictJSON, when true, makes JSON config decoders skip the custom
// comment-stripping reader and parse input as strict RFC 8259 JSON.
//
// Enabled by setting the env variable xray.json.strict=true (or its normalized
// form XRAY_JSON_STRICT=true). Default false preserves backward-compatible
// behavior for human-edited configs that may contain comments or other
// JSON5/JSONC syntax.
var UseStrictJSON = platform.NewEnvFlag(platform.UseStrictJSON).GetValue(func() string { return "" }) == "true"

func MergeConfigFromFiles(files []*configpb.ConfigSource) (string, error) {
	c, err := mergeConfigs(files, nil)
	if err != nil {
		return "", err
	}

	if j, ok := creflect.MarshalToJson(c, true); ok {
		return j, nil
	}
	return "", errors.New("marshal to json failed.")
}

// mergeConfigs decodes and merges files. inspect, if not nil, gets the content
// of each file before it is decoded.
func mergeConfigs(files []*configpb.ConfigSource, inspect func(file *configpb.ConfigSource, content []byte)) (*conf.Config, error) {
	cf := &conf.Config{}
	for i, file := range files {
		errors.LogInfo(context.Background(), "Reading config: ", file)
		r, err := source.Open(file.Name)
		if err != nil {
			return nil, errors.New("failed to read config: ", file).Base(err)
		}
		if inspect != nil {
			content, err := io.ReadAll(r)
			if err != nil {
				return nil, errors.New("failed to read config: ", file).Base(err)
			}
			inspect(file, content)
			r = bytes.NewReader(content)
		}
		decoder := ReaderDecoderByFormat[file.Format]
		if file.Format == "json" && UseStrictJSON {
			decoder = DecodeJSONConfigStrict
		}
		c, err := decoder(r)
		if err != nil {
			return nil, errors.New("failed to decode config: ", file).Base(err)
		}
		for j := range c.InboundConfigs {
			c.InboundConfigs[j].Source = file.Name
		}
		for j := range c.OutboundConfigs {
			c.OutboundConfigs[j].Source = file.Name
		}
		if i == 0 {
			*cf = *c
			continue
		}
		cf.Override(c, file.Name)
	}
	return cf, nil
}

func BuildConfig(files []*configpb.ConfigSource) (*configpb.Config, error) {
	config, err := mergeConfigs(files, nil)
	if err != nil {
		return nil, err
	}
	return config.Build()
}

// IgnoredField is a field of a config file that Xray ignores.
type IgnoredField struct {
	File string
	Path string
	// Reason tells why a known field has no effect. It is empty if Xray does
	// not know the field.
	Reason string
}

func (f IgnoredField) String() string {
	if f.Reason == "" {
		return fmt.Sprintf("Unknown field %q in %s", f.Path, f.File)
	}
	return fmt.Sprintf("Ineffective field %q in %s: %s", f.Path, f.File, f.Reason)
}

// CheckConfig is BuildConfig that also returns the fields of the files that
// Xray ignores. They are returned with an error too: a misspelled or misplaced
// field can be the reason for it.
func CheckConfig(files []*configpb.ConfigSource) (*configpb.Config, []IgnoredField, error) {
	var ignored []IgnoredField
	var contents []conf.ConfigFile
	config, err := mergeConfigs(files, func(file *configpb.ConfigSource, content []byte) {
		var data []byte
		var err error
		reader := bytes.NewReader(content)
		switch file.Format {
		case "yaml":
			data, err = yamlToJSON(reader)
		case "toml":
			data, err = tomlToJSON(reader)
		default:
			if UseStrictJSON {
				data = content
			} else {
				data, err = io.ReadAll(&json_reader.Reader{Reader: reader})
			}
		}
		if err != nil {
			return // the decoder reports it
		}
		for _, path := range conf.UnknownFields(data) {
			ignored = append(ignored, IgnoredField{File: file.Name, Path: path})
		}
		contents = append(contents, conf.ConfigFile{Name: file.Name, Data: data})
	})
	if err != nil {
		return nil, ignored, err
	}
	for _, field := range conf.IneffectiveFields(contents, config) {
		ignored = append(ignored, IgnoredField(field))
	}
	built, err := config.Build()
	return built, ignored, err
}

type readerDecoder func(io.Reader) (*conf.Config, error)

var ReaderDecoderByFormat = map[string]readerDecoder{
	"json": DecodeJSONConfig,
	"yaml": DecodeYAMLConfig,
	"toml": DecodeTOMLConfig,
}
