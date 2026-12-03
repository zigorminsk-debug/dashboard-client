package hw

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// xnode is a generic XML element (SOAP answers of vSphere are walked by
// local names — the schema is huge and only a few fields are needed).
type xnode struct {
	Name  string
	Type  string // xsi:type
	Attrs map[string]string
	Text  string
	Kids  []*xnode
	buf   []byte // text being collected (Text is set when the element ends)
}

// maxXMLDepth limits nesting: find/findAll recurse over the tree, and a
// hostile answer of 64 MB of «<a><a><a>…» would otherwise overflow the
// goroutine stack — a fatal error that stops the whole server (security
// audit A-15). Real vSphere answers are a few dozen levels deep.
const maxXMLDepth = 256

var errXMLDepth = errors.New("XML-ответ слишком глубоко вложен")

// maxXMLNodes limits the elements of an answer: every element is a node of
// about 150 bytes, so 64 MB of «<a/>» from a hostile device took several
// gigabytes of memory (A-25). Real vSphere answers hold tens of thousands.
const maxXMLNodes = 200000

var errXMLNodes = errors.New("XML-ответ содержит слишком много элементов")

func parseXML(r io.Reader) (*xnode, error) {
	d := xml.NewDecoder(r)
	d.Strict = false
	root := &xnode{Name: "#root"}
	stack := []*xnode{root}
	nodes := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xnode{Name: t.Name.Local}
			for _, a := range t.Attr {
				if a.Name.Local == "type" && a.Name.Space != "" { // xsi:type
					n.Type = a.Value
					if i := strings.IndexByte(n.Type, ':'); i >= 0 {
						n.Type = n.Type[i+1:]
					}
					continue
				}
				if n.Attrs == nil {
					n.Attrs = map[string]string{}
				}
				n.Attrs[a.Name.Local] = a.Value
			}
			if len(stack) > maxXMLDepth {
				return nil, errXMLDepth
			}
			if nodes++; nodes > maxXMLNodes {
				return nil, errXMLNodes
			}
			top := stack[len(stack)-1]
			top.Kids = append(top.Kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				top := stack[len(stack)-1]
				top.Text, top.buf = string(top.buf), nil
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			// appended to a byte buffer: «Text += …» was quadratic when the
			// text is split into many pieces by comments (CPU DoS, A-15)
			top := stack[len(stack)-1]
			top.buf = append(top.buf, t...)
		}
	}
	return root, nil
}

// kid returns the first child with the name.
func (n *xnode) kid(name string) *xnode {
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if k.Name == name {
			return k
		}
	}
	return nil
}

// kids returns all children with the name.
func (n *xnode) kids(name string) []*xnode {
	if n == nil {
		return nil
	}
	var out []*xnode
	for _, k := range n.Kids {
		if k.Name == name {
			out = append(out, k)
		}
	}
	return out
}

// path follows child names and returns the trimmed text.
func (n *xnode) path(names ...string) string {
	for _, name := range names {
		n = n.kid(name)
		if n == nil {
			return ""
		}
	}
	return strings.TrimSpace(n.Text)
}

// find returns the first descendant with the name (depth first).
func (n *xnode) find(name string) *xnode {
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if k.Name == name {
			return k
		}
		if f := k.find(name); f != nil {
			return f
		}
	}
	return nil
}

// findAll returns all descendants with the name.
func (n *xnode) findAll(name string) []*xnode {
	if n == nil {
		return nil
	}
	var out []*xnode
	for _, k := range n.Kids {
		if k.Name == name {
			out = append(out, k)
		}
		out = append(out, k.findAll(name)...)
	}
	return out
}

func xmlEsc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}
