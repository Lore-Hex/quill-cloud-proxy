package cstoken

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// maxJSONDepth bounds how deeply objects and lists may nest. A launcher token
// nests four deep; the issuer's documents nest three deep.
const maxJSONDepth = 16

var errNotStrictJSON = errors.New("cstoken: not one strict JSON object")

// decodeObject parses data as exactly one JSON object with nothing after it.
//
// It refuses invalid UTF-8, a key given twice in any object at any depth,
// nesting deeper than maxJSONDepth, and any data after the object. It does not
// refuse unknown keys: the documents read through it (a token's header and
// claims, the issuer's configuration, a key set) are written by Google and
// carry members this package never looks at, or may come to carry them. The
// one member that is refused for being there, the header's crit, is refused
// by readHeader.
//
// Objects become map[string]any, lists []any and numbers json.Number, so no
// number is ever rounded through a float. Keys keep their exact spelling: a
// caller that looks up "iss" never finds "ISS", which decoding into a struct
// would have allowed.
func decodeObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errNotStrictJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := decodeValue(dec, 0)
	if err != nil {
		return nil, errNotStrictJSON
	}
	object, isObject := value.(map[string]any)
	if !isObject {
		return nil, errNotStrictJSON
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotStrictJSON
	}
	return object, nil
}

// decodeValue reads one JSON value. depth is the number of objects and lists
// the value is already inside.
func decodeValue(dec *json.Decoder, depth int) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, opens := token.(json.Delim)
	if !opens {
		return token, nil // a string, a json.Number, a bool or nil
	}
	if depth >= maxJSONDepth {
		return nil, errNotStrictJSON
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, isString := keyToken.(string)
			if !isString {
				return nil, errNotStrictJSON
			}
			if _, twice := object[key]; twice {
				return nil, errNotStrictJSON
			}
			value, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		if _, err := dec.Token(); err != nil { // the closing brace
			return nil, err
		}
		return object, nil
	case '[':
		list := []any{}
		for dec.More() {
			value, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		if _, err := dec.Token(); err != nil { // the closing bracket
			return nil, err
		}
		return list, nil
	default:
		return nil, errNotStrictJSON
	}
}
