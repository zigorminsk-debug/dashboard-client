// Package jsonlimit checks the shape of untrusted JSON before it is decoded.
//
// encoding/json allocates a Go value for every object and array: a few
// kilobytes of gzip with millions of «{}» turn into gigabytes of memory
// (security audit A-25). Check counts them on the raw bytes first.
package jsonlimit

import "errors"

// ErrShape is returned for JSON over the limits.
var ErrShape = errors.New("JSON: слишком много элементов или слишком глубокая вложенность")

// Limits of a JSON document.
type Limits struct {
	Array      int // elements in one array
	Containers int // objects and arrays in the whole document
	Depth      int // nesting
}

// Check rejects b when it exceeds lim. It does not validate the syntax: the
// decoder does that afterwards.
func Check(b []byte, lim Limits) error {
	type frame struct {
		arr    bool
		n      int
		expect bool // an array waits for a value
	}
	stack := make([]frame, 0, 16)
	containers := 0
	value := func() error {
		if len(stack) == 0 {
			return nil
		}
		top := &stack[len(stack)-1]
		if !top.arr || !top.expect {
			return nil
		}
		top.expect = false
		top.n++
		if top.n > lim.Array {
			return ErrShape
		}
		return nil
	}
	for i := 0; i < len(b); i++ {
		switch c := b[i]; c {
		case ' ', '\t', '\r', '\n', ':':
		case '[', '{':
			if err := value(); err != nil {
				return err
			}
			containers++
			if containers > lim.Containers || len(stack) >= lim.Depth {
				return ErrShape
			}
			stack = append(stack, frame{arr: c == '[', expect: c == '['})
		case ']', '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ',':
			if len(stack) > 0 && stack[len(stack)-1].arr {
				stack[len(stack)-1].expect = true
			}
		case '"':
			if err := value(); err != nil {
				return err
			}
			for i++; i < len(b); i++ {
				if b[i] == '\\' {
					i++
				} else if b[i] == '"' {
					break
				}
			}
		default: // numbers, true, false, null
			if err := value(); err != nil {
				return err
			}
		}
	}
	return nil
}
