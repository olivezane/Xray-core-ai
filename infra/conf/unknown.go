package conf

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vless"
)

// UnknownFields returns the paths of the fields in a JSON config that no
// config struct has, such as "inbounds[0].setings". Decoding ignores them, so
// a misspelled option is otherwise silently without effect.
//
// The known fields are read from the config structs themselves. Keys that
// start with "_", "$", "#" or "//" are taken as comments. Invalid JSON has no
// unknown fields: decoding it reports the error.
func UnknownFields(data []byte) []string {
	var unknown []string
	findUnknownFields(data, []reflect.Type{reflect.TypeFor[Config]()}, "", &unknown)
	return unknown
}

// rawField names a json.RawMessage field, or a list of them.
type rawField struct {
	owner reflect.Type
	name  string
}

// rawFieldTypes tells which types a raw field is decoded into, given the
// object the field is in. Raw fields not listed are not checked.
var rawFieldTypes = map[rawField]func(owner, raw json.RawMessage) []reflect.Type{
	{reflect.TypeFor[InboundDetourConfig](), "settings"}:  typesByOwner(inboundConfigLoader),
	{reflect.TypeFor[OutboundDetourConfig](), "settings"}: typesByOwner(outboundConfigLoader),
	{reflect.TypeFor[StrategyConfig](), "settings"}: func(owner, _ json.RawMessage) []reflect.Type {
		var strategy StrategyConfig
		if json.Unmarshal(owner, &strategy) == nil && strategy.Type == "" {
			// The default of BalancingRule.Build.
			owner = json.RawMessage(`{"type": "` + strategyRandom + `"}`)
		}
		return strategyConfigLoader.typesOf(owner)
	},
	{reflect.TypeFor[Mask](), "settings"}: typesByOwner(tcpmaskLoader, udpmaskLoader),
	{reflect.TypeFor[TCPConfig](), "header"}: func(_, raw json.RawMessage) []reflect.Type {
		types := tcpHeaderLoader.typesOf(raw)
		if types == nil {
			return nil
		}
		return append(types, reflect.TypeFor[typeField]())
	},
	{reflect.TypeFor[SplitHTTPConfig](), "extra"}: fixedTypes(reflect.TypeFor[SplitHTTPConfig]()),
	// "type": "field" is no longer read, but most configs still have it.
	{reflect.TypeFor[RouterConfig](), "rules"}:         fixedTypes(reflect.TypeFor[routerFieldRule](), reflect.TypeFor[typeField]()),
	{reflect.TypeFor[VLessInboundConfig](), "users"}:   fixedTypes(reflect.TypeFor[protocol.User](), reflect.TypeFor[vless.Account]()),
	{reflect.TypeFor[VLessInboundConfig](), "clients"}: fixedTypes(reflect.TypeFor[protocol.User](), reflect.TypeFor[vless.Account]()),
	{reflect.TypeFor[VMessInboundConfig](), "users"}:   fixedTypes(reflect.TypeFor[protocol.User](), reflect.TypeFor[VMessAccount]()),
	{reflect.TypeFor[VMessInboundConfig](), "clients"}: fixedTypes(reflect.TypeFor[protocol.User](), reflect.TypeFor[VMessAccount]()),
}

type typeField struct {
	Type string `json:"type"`
}

func fixedTypes(types ...reflect.Type) func(owner, raw json.RawMessage) []reflect.Type {
	return func(_, _ json.RawMessage) []reflect.Type { return types }
}

func typesByOwner(loaders ...*JSONConfigLoader) func(owner, raw json.RawMessage) []reflect.Type {
	return func(owner, _ json.RawMessage) []reflect.Type {
		var types []reflect.Type
		for _, loader := range loaders {
			types = append(types, loader.typesOf(owner)...)
		}
		return types
	}
}

// typesOf returns the type of the config that the ID in obj selects, or nil
// when there is none.
func (v *JSONConfigLoader) typesOf(obj json.RawMessage) []reflect.Type {
	var fields map[string]json.RawMessage
	if json.Unmarshal(obj, &fields) != nil {
		return nil
	}
	for key, value := range fields {
		var id string
		if !strings.EqualFold(key, v.idKey) || json.Unmarshal(value, &id) != nil {
			continue
		}
		if config, err := v.cache.CreateConfig(strings.ToLower(id)); err == nil {
			return []reflect.Type{reflect.TypeOf(config)}
		}
	}
	return nil
}

var (
	rawMessageType  = reflect.TypeFor[json.RawMessage]()
	unmarshalerType = reflect.TypeFor[json.Unmarshaler]()
)

// findUnknownFields checks a value that is decoded into each of types. A field
// is known if any of them has it.
func findUnknownFields(raw json.RawMessage, types []reflect.Type, path string, unknown *[]string) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return
	}

	if raw[0] == '[' {
		var elems []reflect.Type
		for _, t := range types {
			switch t = checkedType(t); {
			case t == nil:
				return
			case t == reflect.TypeFor[FakeDNSConfig]():
				elems = append(elems, reflect.TypeFor[FakeDNSPoolElementConfig]())
			case t.Kind() == reflect.Slice || t.Kind() == reflect.Array:
				elems = append(elems, t.Elem())
			}
		}
		var items []json.RawMessage
		if len(elems) == 0 || json.Unmarshal(raw, &items) != nil {
			return
		}
		for i, item := range items {
			findUnknownFields(item, elems, path+"["+strconv.Itoa(i)+"]", unknown)
		}
		return
	}

	var owners []reflect.Type
	for _, t := range types {
		switch t = checkedType(t); {
		case t == nil:
			return
		case t == reflect.TypeFor[FakeDNSConfig]():
			owners = append(owners, reflect.TypeFor[FakeDNSPoolElementConfig]())
		case t.Kind() == reflect.Struct || t.Kind() == reflect.Map:
			owners = append(owners, t)
		}
	}
	var fields map[string]json.RawMessage
	if len(owners) == 0 || json.Unmarshal(raw, &fields) != nil {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		value := fields[key]
		fieldPath := key
		if path != "" {
			fieldPath = path + "." + key
		}
		var fieldTypes []reflect.Type
		known, checked := false, true
		for _, owner := range owners {
			if owner.Kind() == reflect.Map {
				known = true
				fieldTypes = append(fieldTypes, owner.Elem())
				continue
			}
			name, t := jsonField(owner, key)
			if t == nil {
				continue
			}
			known = true
			if !holdsRaw(t) {
				fieldTypes = append(fieldTypes, t)
				continue
			}
			var resolved []reflect.Type
			if resolve := rawFieldTypes[rawField{owner, name}]; resolve != nil {
				resolved = resolve(raw, value)
			}
			if len(resolved) == 0 {
				checked = false
			}
			for _, r := range resolved {
				if t.Kind() == reflect.Slice && t != rawMessageType {
					r = reflect.SliceOf(r)
				}
				fieldTypes = append(fieldTypes, r)
			}
		}
		switch {
		case !known:
			if !isCommentKey(key) {
				*unknown = append(*unknown, fieldPath)
			}
		case checked:
			findUnknownFields(value, fieldTypes, fieldPath, unknown)
		}
	}
}

// checkedType returns the type under pointers, or nil if what it accepts
// cannot be told from the type.
func checkedType(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeFor[FakeDNSConfig]() {
		return t // one pool or a list of them
	}
	if t.Kind() == reflect.Interface || t == rawMessageType {
		return nil
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) && !hasJSONTags(t) {
		return nil
	}
	return t
}

// hasJSONTags tells whether every exported field of a struct has a JSON name.
// A struct with its own UnmarshalJSON and such fields reads an object with
// these fields; one without them reads something else.
func hasJSONTags(t reflect.Type) bool {
	if t.Kind() != reflect.Struct {
		return false
	}
	tagged := false
	for i := range t.NumField() {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}
		if field.Tag.Get("json") == "" {
			return false
		}
		tagged = true
	}
	return tagged
}

func holdsRaw(t reflect.Type) bool {
	for t != rawMessageType && (t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice) {
		t = t.Elem()
	}
	return t == rawMessageType
}

// jsonField returns the JSON name and the type of the field of struct t that
// key is decoded into, matching names as encoding/json does.
func jsonField(t reflect.Type, key string) (string, reflect.Type) {
	var foldName string
	var foldType reflect.Type
	for _, field := range reflect.VisibleFields(t) {
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if !field.IsExported() || tag == "-" || (field.Anonymous && name == "") {
			continue
		}
		if name == "" {
			name = field.Name
		}
		if name == key {
			return name, field.Type
		}
		if foldType == nil && strings.EqualFold(name, key) {
			foldName, foldType = name, field.Type
		}
	}
	return foldName, foldType
}

func isCommentKey(key string) bool {
	return key == "" || strings.ContainsRune("_$#", rune(key[0])) || strings.HasPrefix(key, "//")
}
