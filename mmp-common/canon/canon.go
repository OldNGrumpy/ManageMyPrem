// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package canon implements MMP's strict JSON parser and JCS (RFC 8785) canonicalization (LLD Common 3).
//
// The parser is written here instead of using encoding/json, because encoding/json silently replaces lone
// surrogates with U+FFFD, accepts duplicate member names, and matches struct fields case-insensitively
// (so {"device_id":"A","Device_id":"B"} would decode as "B" while every other JSON reader sees "A").
package canon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxDepth = 16
	MaxSafe  = 1<<53 - 1
)

var (
	ErrSyntax    = errors.New("canon: syntax error")
	ErrDuplicate = errors.New("canon: duplicate member name")
	ErrNumber    = errors.New("canon: number not allowed (integers within ±(2^53-1) only)")
	ErrDepth     = errors.New("canon: nesting deeper than 16")
	ErrUTF8      = errors.New("canon: invalid UTF-8 or lone surrogate")
	ErrUnknown   = errors.New("canon: unknown member")
)

// Value is the parsed tree: map[string]any, []any, string, int64, bool or nil.
type Value = any

// Parse decodes data strictly (I-JSON, integers only, no duplicates, depth ≤ 16, valid UTF-8, no lone surrogates).
func Parse(data []byte) (Value, error) {
	if !utf8.Valid(data) {
		return nil, ErrUTF8
	}
	p := parser{b: data}
	p.ws()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fmt.Errorf("%w: trailing data at %d", ErrSyntax, p.i)
	}
	return v, nil
}

type parser struct {
	b []byte
	i int
}

func (p *parser) ws() {
	for p.i < len(p.b) && (p.b[p.i] == ' ' || p.b[p.i] == '\t' || p.b[p.i] == '\n' || p.b[p.i] == '\r') {
		p.i++
	}
}

func (p *parser) errf(f string, a ...any) error {
	return fmt.Errorf("%w: "+f+" at %d", append([]any{ErrSyntax}, append(a, p.i)...)...)
}

func (p *parser) lit(s string, v Value) (Value, error) {
	if !bytes.HasPrefix(p.b[p.i:], []byte(s)) {
		return nil, p.errf("bad literal")
	}
	p.i += len(s)
	return v, nil
}

// value parses one value; depth is the number of containers already open around it. Only containers count
// towards MaxDepth: 16 nested arrays/objects are allowed, a 17th is refused, and scalars never are.
func (p *parser) value(depth int) (Value, error) {
	if p.i < len(p.b) && (p.b[p.i] == '{' || p.b[p.i] == '[') && depth >= MaxDepth {
		return nil, ErrDepth
	}
	if p.i >= len(p.b) {
		return nil, p.errf("unexpected end")
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == 't':
		return p.lit("true", true)
	case c == 'f':
		return p.lit("false", false)
	case c == 'n':
		return p.lit("null", nil)
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	}
	return nil, p.errf("unexpected character")
}

func (p *parser) object(depth int) (Value, error) {
	p.i++ // {
	obj := map[string]any{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return obj, nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, p.errf("expected member name")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		key := k.(string)
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicate, key)
		}
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, p.errf("expected ':'")
		}
		p.i++
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		obj[key] = v
		p.ws()
		if p.i >= len(p.b) {
			return nil, p.errf("unexpected end")
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == '}' {
			p.i++
			return obj, nil
		}
		return nil, p.errf("expected ',' or '}'")
	}
}

func (p *parser) array(depth int) (Value, error) {
	p.i++ // [
	arr := []any{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return arr, nil
	}
	for {
		p.ws()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, p.errf("unexpected end")
		}
		if p.b[p.i] == ',' {
			p.i++
			continue
		}
		if p.b[p.i] == ']' {
			p.i++
			return arr, nil
		}
		return nil, p.errf("expected ',' or ']'")
	}
}

func (p *parser) number() (Value, error) {
	start := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.b) || p.b[p.i] < '0' || p.b[p.i] > '9' {
		return nil, p.errf("bad number")
	}
	if p.b[p.i] == '0' && p.i+1 < len(p.b) && p.b[p.i+1] >= '0' && p.b[p.i+1] <= '9' {
		return nil, p.errf("leading zero")
	}
	for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
		p.i++
	}
	if p.i < len(p.b) && (p.b[p.i] == '.' || p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		return nil, ErrNumber
	}
	s := string(p.b[start:p.i])
	if s == "-0" {
		return nil, ErrNumber
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > MaxSafe || n < -MaxSafe {
		return nil, ErrNumber
	}
	return n, nil
}

func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b[:4]), 16, 16)
	return rune(v), err == nil
}

func (p *parser) str() (Value, error) {
	p.i++ // opening quote
	var sb strings.Builder
	for {
		if p.i >= len(p.b) {
			return nil, p.errf("unterminated string")
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return sb.String(), nil
		case c < 0x20:
			return nil, p.errf("control character in string")
		case c == '\\':
			if p.i+1 >= len(p.b) {
				return nil, p.errf("bad escape")
			}
			e := p.b[p.i+1]
			p.i += 2
			switch e {
			case '"', '\\', '/':
				sb.WriteByte(e)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case 'u':
				r, ok := hex4(p.b[p.i:])
				if !ok {
					return nil, p.errf("bad \\u escape")
				}
				p.i += 4
				if utf16.IsSurrogate(r) {
					if r >= 0xDC00 || p.i+6 > len(p.b) || p.b[p.i] != '\\' || p.b[p.i+1] != 'u' {
						return nil, ErrUTF8
					}
					r2, ok := hex4(p.b[p.i+2:])
					if !ok || r2 < 0xDC00 || r2 > 0xDFFF {
						return nil, ErrUTF8
					}
					p.i += 6
					r = utf16.DecodeRune(r, r2)
				}
				sb.WriteRune(r)
			default:
				return nil, p.errf("bad escape")
			}
		default:
			r, n := utf8.DecodeRune(p.b[p.i:])
			sb.WriteRune(r) // input already checked as valid UTF-8 (Go's decoder refuses encoded surrogates)
			p.i += n
		}
	}
}

// Canonical returns the JCS form of a parsed value.
func Canonical(v Value) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Canonicalize parses data strictly and returns its JCS form.
func Canonicalize(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Canonical(v)
}

// IsCanonical reports whether data parses strictly and is byte-identical to its JCS form.
func IsCanonical(data []byte) bool {
	c, err := Canonicalize(data)
	return err == nil && bytes.Equal(c, data)
}

func write(b *bytes.Buffer, v Value) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case int64:
		if t > MaxSafe || t < -MaxSafe {
			return ErrNumber
		}
		b.WriteString(strconv.FormatInt(t, 10))
	case string:
		writeString(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) }) // RFC 8785 3.2.3
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			if err := write(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("canon: unsupported type %T", v)
	}
	return nil
}

func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// writeString follows ECMAScript JSON.stringify, as RFC 8785 3.2.2.2 requires.
func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// Marshal encodes a Go value (encoding/json tags) and returns its JCS form.
func Marshal(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return Canonicalize(raw)
}

// Decode parses data strictly and decodes it into out (a pointer to a struct), rejecting unknown members.
// Member names must match the json tags exactly, including case.
func Decode(data []byte, out any) error {
	v, err := Parse(data)
	if err != nil {
		return err
	}
	return DecodeValue(v, out)
}

// DecodeValue is Decode for an already parsed tree.
func DecodeValue(v Value, out any) error {
	rv := reflect.ValueOf(out)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return errors.New("canon: Decode needs a non-nil pointer")
	}
	if err := checkMembers(v, rv.Elem().Type(), ""); err != nil {
		return err
	}
	c, err := Canonical(v)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(c))
	dec.UseNumber()
	return dec.Decode(out)
}

var rawMessage = reflect.TypeOf(json.RawMessage(nil))

// checkMembers walks the tree against the Go type: every object member must be an exact (case-sensitive)
// json tag of the struct; maps accept any key; no further checks for scalars (encoding/json does those). A
// json.RawMessage member takes any value; it receives the value's canonical (JCS) bytes.
func checkMembers(v Value, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == rawMessage { // a verbatim member (agent API and IPC bodies carry envelopes, slice 1): any strict value
		return nil
	}
	switch val := v.(type) {
	case map[string]any:
		switch t.Kind() {
		case reflect.Struct:
			fields := map[string]reflect.Type{}
			collectFields(t, fields)
			for k, sub := range val {
				ft, ok := fields[k]
				if !ok {
					return fmt.Errorf("%w: %s%s", ErrUnknown, path, k)
				}
				if err := checkMembers(sub, ft, path+k+"."); err != nil {
					return err
				}
			}
		case reflect.Map:
			for k, sub := range val {
				if err := checkMembers(sub, t.Elem(), path+k+"."); err != nil {
					return err
				}
			}
		case reflect.Interface:
		default:
			return fmt.Errorf("canon: %s: object where %s expected", path, t.Kind())
		}
	case []any:
		if t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
			for i, sub := range val {
				if err := checkMembers(sub, t.Elem(), fmt.Sprintf("%s%d.", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func collectFields(t reflect.Type, into map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct && f.Tag.Get("json") == "" {
			collectFields(f.Type, into)
			continue
		}
		if !f.IsExported() {
			continue
		}
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		into[name] = f.Type
	}
}
