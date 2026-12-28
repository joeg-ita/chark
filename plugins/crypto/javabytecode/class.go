package javabytecode

import (
	"encoding/binary"
	"errors"
)

// Constant pool tags of the class file format.
const (
	tagUTF8    = 1
	tagInteger = 3
	tagFloat   = 4
	tagLong    = 5
	tagDouble  = 6
	tagClass   = 7
	tagString  = 8
	tagField   = 9
	tagMethod  = 10
	tagIfcM    = 11
	tagNameTyp = 12
	tagHandle  = 15
	tagMType   = 16
	tagDynamic = 17
	tagInvoke  = 18
	tagModule  = 19
	tagPackage = 20
)

type constant struct {
	tag  byte
	a, b uint16
	n    int32
	s    string
}

type method struct {
	name, desc string
	private    bool
	static     bool
	code       []byte
	handlers   []int
	lines      [][2]int // start of the code, line
}

// line returns the line of the source for a position of the code, 0 if unknown.
func (m *method) line(pc int) int {
	out := 0
	for _, l := range m.lines {
		if l[0] <= pc {
			out = l[1]
		}
	}
	return out
}

type class struct {
	pool    []constant
	name    string
	methods []*method
	// recipes are the arguments of the call sites that join strings, by bootstrap method.
	recipes []string
}

var errClass = errors.New("damaged class file")

type cursor struct {
	b      []byte
	failed bool
}

func (c *cursor) take(n int) []byte {
	if n < 0 || n > len(c.b) {
		c.failed = true
	}
	if c.failed {
		return make([]byte, min(max(n, 0), 8))
	}
	out := c.b[:n]
	c.b = c.b[n:]
	return out
}

func (c *cursor) u1() int { return int(c.take(1)[0]) }
func (c *cursor) u2() int { return int(binary.BigEndian.Uint16(c.take(2))) }
func (c *cursor) u4() int { return int(binary.BigEndian.Uint32(c.take(4))) }

// parseClass reads the constant pool and the code of a class file.
func parseClass(b []byte) (*class, error) {
	c := &cursor{b: b}
	if c.u4() != 0xcafebabe {
		return nil, errClass
	}
	c.take(4) // the version
	out := &class{pool: make([]constant, c.u2())}
	for i := 1; i < len(out.pool) && !c.failed; i++ {
		k := constant{tag: byte(c.u1())}
		switch k.tag {
		case tagUTF8:
			k.s = string(c.take(c.u2()))
		case tagInteger:
			k.n = int32(uint32(c.u4()))
		case tagFloat:
			c.take(4)
		case tagLong, tagDouble:
			c.take(8)
			out.pool[i] = k
			i++ // it takes two places
			continue
		case tagClass, tagString, tagMType, tagModule, tagPackage:
			k.a = uint16(c.u2())
		case tagField, tagMethod, tagIfcM, tagNameTyp, tagDynamic, tagInvoke:
			k.a, k.b = uint16(c.u2()), uint16(c.u2())
		case tagHandle:
			c.take(3)
		default:
			return nil, errClass
		}
		out.pool[i] = k
	}
	c.take(2) // the access flags
	out.name = out.str(out.at(c.u2()).a)
	c.take(2)          // the superclass
	c.take(2 * c.u2()) // the interfaces
	for range c.u2() {
		c.take(6)
		skipAttributes(c)
		if c.failed {
			return nil, errClass
		}
	}
	for range c.u2() {
		flags := c.u2()
		m := &method{private: flags&2 != 0, static: flags&8 != 0, name: out.str(uint16(c.u2())), desc: out.str(uint16(c.u2()))}
		for range c.u2() {
			name, body := out.str(uint16(c.u2())), c.take(c.u4())
			if name == "Code" {
				out.readCode(m, &cursor{b: body})
			}
			if c.failed {
				return nil, errClass
			}
		}
		if c.failed {
			return nil, errClass
		}
		out.methods = append(out.methods, m)
	}
	for range c.u2() {
		name, body := out.str(uint16(c.u2())), &cursor{b: c.take(c.u4())}
		if c.failed {
			break // the code is there already
		}
		if name == "BootstrapMethods" {
			for range body.u2() {
				body.take(2)
				recipe := ""
				for i := range body.u2() {
					if k := out.at(body.u2()); i == 0 && k.tag == tagString {
						recipe = out.str(k.a)
					}
					if body.failed {
						break
					}
				}
				if body.failed {
					break
				}
				out.recipes = append(out.recipes, recipe)
			}
		}
	}
	return out, nil
}

func skipAttributes(c *cursor) {
	for range c.u2() {
		if c.failed {
			return
		}
		c.take(2)
		c.take(c.u4())
	}
}

func (cl *class) readCode(m *method, c *cursor) {
	c.take(4) // the sizes of the stack and of the locals
	code := c.take(c.u4())
	for range c.u2() {
		c.take(4)
		m.handlers = append(m.handlers, c.u2())
		c.take(2)
		if c.failed {
			return
		}
	}
	for range c.u2() {
		name, body := cl.str(uint16(c.u2())), &cursor{b: c.take(c.u4())}
		if c.failed {
			return
		}
		if name == "LineNumberTable" {
			for range body.u2() {
				if body.failed {
					break
				}
				m.lines = append(m.lines, [2]int{body.u2(), body.u2()})
			}
		}
	}
	m.code = code
}

func (cl *class) at(i int) constant {
	if i <= 0 || i >= len(cl.pool) {
		return constant{}
	}
	return cl.pool[i]
}

func (cl *class) str(i uint16) string { return cl.at(int(i)).s }

// member resolves a reference to a field or a method.
func (cl *class) member(i int) (owner, name, desc string) {
	k := cl.at(i)
	nt := cl.at(int(k.b))
	return cl.str(cl.at(int(k.a)).a), cl.str(nt.a), cl.str(nt.b)
}

func (cl *class) className(i int) string { return cl.str(cl.at(i).a) }

// arguments splits the descriptor of a method: its parameters and what it returns.
func arguments(desc string) (params []string, result string) {
	if desc == "" || desc[0] != '(' {
		return nil, "V"
	}
	i := 1
	for i < len(desc) && desc[i] != ')' {
		start := i
		for i < len(desc) && desc[i] == '[' {
			i++
		}
		if i < len(desc) && desc[i] == 'L' {
			for i < len(desc) && desc[i] != ';' {
				i++
			}
		}
		i = min(i+1, len(desc))
		params = append(params, desc[start:i])
	}
	if i+1 > len(desc) {
		return params, "V"
	}
	return params, desc[i+1:]
}
