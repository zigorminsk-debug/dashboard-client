package jsonlimit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	lim := Limits{Array: 3, Containers: 5, Depth: 3}
	ok := []string{
		`{}`, `[]`, `[1,2,3]`, `{"a":[1,2,3],"b":"x,y,z,[,{"}`, `["a\"b","c\\",{}]`,
		`{"a":{"b":[1]}}`, `[ 1 , -2.5e3 , null ]`, `{"a":[[],[]]}`,
	}
	for _, s := range ok {
		if !json.Valid([]byte(s)) {
			t.Fatalf("test data %s", s)
		}
		if err := Check([]byte(s), lim); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	bad := []string{
		`[1,2,3,4]`,                            // array
		`["a","b","c","d"]`,                    // array of strings
		`[{},{},{},{},{}]`,                     // array and containers
		`{"a":{},"b":{},"c":{},"d":{},"e":{}}`, // containers in an object
		`{"a":{"b":{"c":{}}}}`,                 // depth
		`[[[[1]]]]`,
	}
	for _, s := range bad {
		if Check([]byte(s), lim) == nil {
			t.Errorf("%s: must be rejected", s)
		}
	}
	// strings with brackets do not count
	s := `{"x":"` + strings.Repeat("[{", 1000) + `"}`
	if err := Check([]byte(s), lim); err != nil {
		t.Errorf("brackets in a string: %v", err)
	}
}

func FuzzCheck(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":"c"}]}`))
	f.Add([]byte(`[{},{},"\"",[]]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		lim := Limits{Array: 4, Containers: 6, Depth: 4}
		if Check(b, lim) != nil || !json.Valid(b) {
			return
		}
		// accepted valid JSON must really be within the limits
		var v interface{}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber() // huge numbers are valid JSON
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		n := 0
		var walk func(v interface{}, d int)
		walk = func(v interface{}, d int) {
			switch x := v.(type) {
			case []interface{}:
				n++
				if len(x) > lim.Array || d >= lim.Depth {
					t.Fatalf("array %d at depth %d accepted: %q", len(x), d, b)
				}
				for _, e := range x {
					walk(e, d+1)
				}
			case map[string]interface{}:
				n++
				if d >= lim.Depth {
					t.Fatalf("depth %d accepted: %q", d, b)
				}
				for _, e := range x {
					walk(e, d+1)
				}
			}
		}
		walk(v, 0)
		if n > lim.Containers {
			t.Fatalf("%d containers accepted: %q", n, b)
		}
	})
}
