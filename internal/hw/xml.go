package hw

import (
	"encoding/xml"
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
}

func parseXML(r io.Reader) (*xnode, error) {
	d := xml.NewDecoder(r)
	d.Strict = false
	root := &xnode{Name: "#root"}
	stack := []*xnode{root}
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
			top := stack[len(stack)-1]
			top.Kids = append(top.Kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			top := stack[len(stack)-1]
			top.Text += string(t)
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
