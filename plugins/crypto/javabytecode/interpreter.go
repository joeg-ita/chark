package javabytecode

import (
	"encoding/binary"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
)

// The interpreter follows constants through the code of a class: from where they are written
// to the call that takes them, through locals, fields, branches, arrays and the methods of
// the same class. It goes over each method once, forwards: what a loop changes is not seen
// by the code before. What it cannot follow is unknown, never a guess.

// maxValues limits the constants that a place can hold.
const maxValues = 32

// maxCode is the limit of the JVM for a method. maxWork is how many values can be copied for a
// class, at the branches above all: a file made on purpose could ask for any number.
const (
	maxCode = 65535
	maxWork = 1 << 20
)

// object is a crypto object created somewhere in the class, with what is known about it.
type object struct {
	service string // Cipher, Signature, ..., SSLContext; "" for a specification
	names   []string
	sizes   []int
	curves  []string
	method  *method
	line    int
	// byParam is set if the name comes from a parameter of the method.
	byParam bool
	// parts are names of which only a part is known.
	parts []string
	// as is the kind of the names, if it is not that of the service; quiet is set if nothing
	// is said when there are none.
	as    string
	quiet bool
	// algs are the algorithms, if they are known already.
	algs []kb.Algorithm
	// api is the member of a library that is used, "" for the Java API.
	api string
}

// array is an array of strings.
type array struct{ strs []string }

// text is a string being joined. The known parts are kept, one after the other.
type text struct {
	fixed string
	// partial is set if something else is in it.
	partial bool
}

// maxText is longer than any name.
const maxText = 200

func (t *text) add(v value) {
	s := ""
	switch {
	case len(v.strs) == 1:
		s = v.strs[0]
	case v.text != nil:
		s, t.partial = v.text.fixed, t.partial || v.text.partial
	default:
		t.partial = true
	}
	if len(t.fixed)+len(s) > maxText {
		s, t.partial = "", true
	}
	t.fixed += s
}

// value returns the string.
func (t *text) value() value {
	if !t.partial {
		return value{strs: []string{t.fixed}}
	}
	return value{text: &text{fixed: t.fixed, partial: true}}
}

// value is what may be in a place: any of these.
type value struct {
	strs   []string
	ints   []int
	params []int // parameters of the method
	objs   []*object
	arr    *array
	text   *text
	wide   bool // long or double
}

func add[T comparable](to []T, v ...T) []T {
	for _, x := range v {
		if !slices.Contains(to, x) && len(to) < maxValues {
			to = append(slices.Clip(to), x)
		}
	}
	return to
}

func union(a, b value) value {
	a.strs, a.ints, a.params, a.objs = add(a.strs, b.strs...), add(a.ints, b.ints...), add(a.params, b.params...), add(a.objs, b.objs...)
	if a.arr == nil {
		a.arr = b.arr
	}
	if a.text == nil {
		a.text = b.text
	}
	return a
}

type state struct {
	stack  []value
	locals map[int]value
}

func (s *state) push(v value) { s.stack = append(s.stack, v) }

func (s *state) pop() value {
	if len(s.stack) == 0 {
		return value{}
	}
	v := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	return v
}

func (s *state) drop(n int) {
	for range n {
		s.pop()
	}
}

func (s *state) clone() *state {
	return &state{stack: slices.Clone(s.stack), locals: maps.Clone(s.locals)}
}

func (s *state) merge(o *state) {
	for i := range min(len(s.stack), len(o.stack)) { // from the top: they should be as long
		x, y := len(s.stack)-1-i, len(o.stack)-1-i
		s.stack[x] = union(s.stack[x], o.stack[y])
	}
	for k, v := range o.locals {
		s.locals[k] = union(s.locals[k], v)
	}
}

// sink is a parameter of a method that ends as the name of an algorithm.
type sink struct {
	service string
	param   int
	as      string // the kind of the name, as in object
}

type interpreter struct {
	class   *class
	fields  map[string]value
	sinks   map[string][]sink // by name and descriptor
	called  map[string]bool   // methods with sinks that the class calls
	objects map[string]*object
	uses    map[string]*object // classes of libraries, by place
	changed bool
	work    int
	root    string            // the library that the class is part of, if any
	roots   map[string]string // the libraries of the classes that it uses
}

// tooMuch counts n more values and reports whether the limit is passed.
func (in *interpreter) tooMuch(n int) bool {
	in.work += n
	return in.work > maxWork
}

// run goes over the class until nothing new is learned about its fields and methods.
func run(c *class) *interpreter {
	in := &interpreter{class: c, fields: map[string]value{}, sinks: map[string][]sink{}, called: map[string]bool{}, objects: map[string]*object{}, uses: map[string]*object{}, root: kb.JavaRoot(c.name), roots: map[string]string{}}
	for range 4 {
		in.changed = false
		for _, m := range c.methods {
			in.method(m)
		}
		if !in.changed {
			break
		}
	}
	return in
}

// object returns the object created at a place, the same at every pass.
func (in *interpreter) object(m *method, pc int, kind, service string) *object {
	key := m.name + m.desc + "@" + strconv.Itoa(pc) + kind
	o := in.objects[key]
	if o == nil {
		o = &object{service: service, method: m, line: m.line(pc)}
		in.objects[key] = o
		in.changed = true
	}
	return o
}

func (in *interpreter) name(o *object, m *method, v value) {
	n := len(o.names)
	if o.names = add(o.names, v.strs...); len(o.names) != n {
		in.changed = true
	}
	if v.text != nil && v.text.partial && v.text.fixed != "" {
		o.parts = add(o.parts, v.text.fixed)
	}
	for _, p := range v.params {
		o.byParam = true
		s := sink{o.service, p, o.as}
		if key := m.name + m.desc; !slices.Contains(in.sinks[key], s) {
			in.sinks[key] = append(in.sinks[key], s)
			in.changed = true
		}
	}
}

func (in *interpreter) store(field string, v value) {
	old := in.fields[field]
	now := union(old, value{strs: v.strs, ints: v.ints, objs: v.objs, arr: v.arr})
	if len(now.strs) != len(old.strs) || len(now.ints) != len(old.ints) || len(now.objs) != len(old.objs) || now.arr != old.arr {
		in.changed = true
	}
	in.fields[field] = now
}

func (in *interpreter) method(m *method) {
	if len(m.code) > maxCode {
		in.work = maxWork + 1
		return
	}
	st := &state{locals: map[int]value{}}
	slot := 0
	if !m.static {
		slot = 1
	}
	params, _ := arguments(m.desc)
	for i, p := range params {
		if p == "Ljava/lang/String;" {
			st.locals[slot] = value{params: []int{i}}
		}
		if slot++; p == "J" || p == "D" {
			slot++
		}
	}
	code := m.code
	pending := map[int]*state{}
	for _, h := range m.handlers {
		pending[h] = &state{stack: []value{{}}, locals: map[int]value{}}
	}
	branch := func(target int) {
		if in.tooMuch(1 + len(st.stack) + len(st.locals)) {
			return
		}
		if p := pending[target]; p != nil {
			p.merge(st)
		} else {
			pending[target] = st.clone()
		}
	}
	reachable := true
	for pc := 0; pc < len(code) && in.work <= maxWork; {
		if p := pending[pc]; p != nil {
			if reachable {
				st.merge(p)
			} else {
				st = p
			}
			delete(pending, pc)
			reachable = true
		}
		op := code[pc]
		n := length(code, pc)
		if n == 0 || pc+n > len(code) {
			return // damaged
		}
		arg := code[pc+1 : pc+n]
		switch {
		case op >= 153 && op <= 166, op == 198, op == 199: // if
			if op >= 159 && op <= 166 {
				st.pop()
			}
			st.pop()
			branch(pc + int(int16(binary.BigEndian.Uint16(arg))))
		case op == 167: // goto
			branch(pc + int(int16(binary.BigEndian.Uint16(arg))))
			reachable = false
		case op == 200: // goto_w
			branch(pc + int(int32(binary.BigEndian.Uint32(arg))))
			reachable = false
		case op == 170, op == 171: // switch
			st.pop()
			for _, t := range targets(code, pc) {
				branch(pc + t)
			}
			reachable = false
		case op >= 172 && op <= 177, op == 191, op == 169: // return, athrow, ret
			reachable = false
		default:
			in.step(m, st, pc, op, arg)
		}
		if !reachable {
			in.tooMuch(len(st.locals))
			st = &state{locals: maps.Clone(st.locals)}
		}
		pc += n
	}
}

// length of an instruction, 0 if it is damaged.
func length(code []byte, pc int) int {
	op := code[pc]
	switch op {
	case 16, 18, 21, 22, 23, 24, 25, 54, 55, 56, 57, 58, 169, 188:
		return 2
	case 17, 19, 20, 132, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168,
		178, 179, 180, 181, 182, 183, 184, 187, 189, 192, 193, 198, 199:
		return 3
	case 197:
		return 4
	case 185, 186, 200, 201:
		return 5
	case 196: // wide
		if pc+1 < len(code) && code[pc+1] == 132 {
			return 6
		}
		return 4
	case 170, 171:
		at := (pc + 4) &^ 3
		if at+12 > len(code) {
			return 0
		}
		a, b := int(int32(binary.BigEndian.Uint32(code[at+4:]))), int(int32(binary.BigEndian.Uint32(code[at+8:])))
		count, size := a, 8+8*a // lookupswitch: a pairs
		if op == 170 {
			count = b - a + 1
			size = 12 + 4*count
		}
		if count < 0 || count > len(code) {
			return 0
		}
		return at - pc + size
	}
	if op > 201 {
		return 0
	}
	return 1
}

// targets of a switch, relative to its position; length has checked the bounds of the counts.
func targets(code []byte, pc int) []int {
	at := (pc + 4) &^ 3
	get := func(i int) int { return int(int32(binary.BigEndian.Uint32(code[i:]))) }
	out := []int{get(at)}
	if code[pc] == 170 {
		for i := range get(at+8) - get(at+4) + 1 {
			out = append(out, get(at+12+4*i))
		}
		return out
	}
	for i := range get(at + 4) {
		out = append(out, get(at+12+8*i))
	}
	return out
}

// step executes an instruction that does not jump.
func (in *interpreter) step(m *method, st *state, pc int, op byte, arg []byte) {
	u2 := func() int { return int(binary.BigEndian.Uint16(arg)) }
	integer := func(n int) { st.push(value{ints: []int{n}}) }
	load := func(i int, wide bool) {
		v := st.locals[i]
		v.wide = wide
		st.push(v)
	}
	// The five types of load and store: int, long, float, double, reference.
	isWide := func(k byte) bool { return k == 1 || k == 3 }
	switch {
	case op == 0, op == 132, op == 192: // nop, iinc, checkcast
		if op == 132 {
			delete(st.locals, int(arg[0]))
		}
	case op == 1, op >= 11 && op <= 13: // null, float
		st.push(value{})
	case op >= 2 && op <= 8:
		integer(int(op) - 3)
	case op == 9, op == 10, op == 14, op == 15, op == 20:
		st.push(value{wide: true})
	case op == 16:
		integer(int(int8(arg[0])))
	case op == 17:
		integer(int(int16(u2())))
	case op == 18, op == 19:
		i := 0
		if op == 18 {
			i = int(arg[0])
		} else {
			i = u2()
		}
		switch k := in.class.at(i); k.tag {
		case tagString:
			st.push(value{strs: []string{in.class.str(k.a)}})
		case tagInteger:
			integer(int(k.n))
		default:
			st.push(value{})
		}
	case op >= 21 && op <= 25:
		load(int(arg[0]), isWide(op-21))
	case op >= 26 && op <= 45:
		load(int((op-26)%4), isWide((op-26)/4))
	case op >= 46 && op <= 53: // from an array
		st.pop()
		a := st.pop()
		v := value{wide: isWide(op - 46)}
		if a.arr != nil && op == 50 {
			v.strs = a.arr.strs
		}
		st.push(v)
	case op >= 54 && op <= 58:
		st.locals[int(arg[0])] = st.pop()
	case op >= 59 && op <= 78:
		st.locals[int((op-59)%4)] = st.pop()
	case op >= 79 && op <= 86: // into an array
		v := st.pop()
		st.pop()
		if a := st.pop(); a.arr != nil {
			a.arr.strs = add(a.arr.strs, v.strs...)
		}
	case op >= 87 && op <= 95:
		stackOp(st, op)
	case op >= 96 && op <= 115: // arithmetic
		st.drop(2)
		st.push(value{wide: isWide((op - 96) % 4)})
	case op >= 116 && op <= 119:
		st.pop()
		st.push(value{wide: isWide(op - 116)})
	case op >= 120 && op <= 131:
		st.drop(2)
		st.push(value{wide: op%2 == 1})
	case op >= 133 && op <= 147: // conversions
		st.pop()
		st.push(value{wide: slices.Contains([]byte{133, 135, 138, 140, 141, 143}, op)})
	case op >= 148 && op <= 152:
		st.drop(2)
		st.push(value{})
	case op == 168, op == 201: // jsr
		st.push(value{})
	case op >= 178 && op <= 181:
		owner, name, desc := in.class.member(u2())
		own := owner == in.class.name
		switch op {
		case 178, 180:
			if op == 180 {
				st.pop()
			}
			v := value{}
			if own {
				v = in.fields[name]
			} else if op == 178 && strings.Contains(owner, tink) && kb.Tink(name) != nil { // PredefinedAeadParameters.AES256_GCM
				in.name(in.object(m, pc, "", templatesService), m, value{strs: []string{name}})
			} else if op == 178 && !in.compared(m, pc) {
				in.library(m, pc, owner, name, nil, nil)
			}
			v.wide = desc == "J" || desc == "D"
			st.push(v)
		case 179, 181:
			v := st.pop()
			if op == 181 {
				st.pop()
			}
			if own {
				in.store(name, v)
			}
		}
	case op >= 182 && op <= 186:
		in.invoke(m, st, pc, op, u2())
	case op == 187: // new
		name := in.class.className(u2())
		in.use(m, pc, name)
		if name == "java/lang/StringBuilder" || name == "java/lang/StringBuffer" {
			st.push(value{text: &text{}})
		} else if specs[name] {
			st.push(value{objs: []*object{in.object(m, pc, "", "")}})
		} else {
			st.push(value{})
		}
	case op == 188, op == 189: // newarray
		st.pop()
		v := value{}
		if op == 189 && in.class.className(u2()) == "java/lang/String" {
			v.arr = &array{}
		}
		st.push(v)
	case op == 190, op == 193: // arraylength, instanceof
		st.pop()
		st.push(value{})
	case op == 194, op == 195: // monitor
		st.pop()
	case op == 196: // wide
		i := int(binary.BigEndian.Uint16(arg[1:]))
		switch w := arg[0]; {
		case w >= 21 && w <= 25:
			load(i, isWide(w-21))
		case w >= 54 && w <= 58:
			st.locals[i] = st.pop()
		default:
			delete(st.locals, i)
		}
	case op == 197: // multianewarray
		st.drop(int(arg[2]))
		st.push(value{})
	}
}

// stackOp executes pop, pop2, dup, ..., swap. A long counts as two.
func stackOp(st *state, op byte) {
	// take pops one value if it is wide, or two.
	take := func() []value {
		a := st.pop()
		if a.wide {
			return []value{a}
		}
		return []value{st.pop(), a}
	}
	put := func(vs ...[]value) {
		for _, v := range vs {
			st.stack = append(st.stack, v...)
		}
	}
	switch op {
	case 87:
		st.pop()
	case 88:
		take()
	case 89:
		a := []value{st.pop()}
		put(a, a)
	case 90:
		a, b := []value{st.pop()}, []value{st.pop()}
		put(a, b, a)
	case 91:
		a := []value{st.pop()}
		b := take()
		put(a, b, a)
	case 92:
		a := take()
		put(a, a)
	case 93:
		a := take()
		b := []value{st.pop()}
		put(a, b, a)
	case 94:
		a := take()
		b := take()
		put(a, b, a)
	case 95:
		a, b := []value{st.pop()}, []value{st.pop()}
		put(a, b)
	}
}

func (in *interpreter) invoke(m *method, st *state, pc int, op byte, ref int) {
	owner, name, desc := in.class.member(ref)
	if op == 186 { // a call site: only the name and the type mean something
		nt := in.class.at(int(in.class.at(ref).b))
		owner, name, desc = "", "", in.class.str(nt.b)
	}
	if in.tooMuch(len(desc) / 16) {
		return
	}
	params, result := arguments(desc)
	args := make([]value, len(params))
	for i := len(params) - 1; i >= 0; i-- {
		args[i] = st.pop()
	}
	var this value
	if op != 184 && op != 186 {
		this = st.pop()
	}
	var out value
	if op == 186 {
		out = in.join(int(in.class.at(ref).a), args)
	} else {
		out = in.call(m, pc, owner, name, params, desc, this, args)
	}
	if result != "V" {
		out.wide = result == "J" || result == "D"
		st.push(out)
	}
}

// join gives the string made by a call site of StringConcatFactory: in the recipe \x01 is an
// argument and \x02 a constant.
func (in *interpreter) join(site int, args []value) value {
	if site >= len(in.class.recipes) || !strings.Contains(in.class.recipes[site], "\x01") {
		return value{}
	}
	t := &text{}
	for i, s := range strings.Split(in.class.recipes[site], "\x01") {
		if i > 0 {
			if i > len(args) {
				return value{}
			}
			t.add(args[i-1])
		}
		t.partial = t.partial || strings.Contains(s, "\x02")
		t.add(value{strs: []string{strings.ReplaceAll(s, "\x02", "")}})
	}
	return t.value()
}

// specs are the classes that describe a key to generate.
var specs = map[string]bool{
	"java/security/spec/ECGenParameterSpec": true, "java/security/spec/NamedParameterSpec": true, "java/security/spec/RSAKeyGenParameterSpec": true,
}

var services = map[string]string{
	"javax/crypto/Cipher": "Cipher", "javax/crypto/Mac": "Mac", "javax/crypto/KeyGenerator": "KeyGenerator", "javax/crypto/SecretKeyFactory": "SecretKeyFactory",
	"javax/crypto/KeyAgreement": "KeyAgreement", "javax/crypto/KEM": "KEM", "javax/crypto/KDF": "KDF", "java/security/MessageDigest": "MessageDigest",
	"java/security/Signature": "Signature", "java/security/KeyPairGenerator": "KeyPairGenerator", "java/security/KeyFactory": "KeyFactory",
	"java/security/SecureRandom": "SecureRandom", "javax/net/ssl/SSLContext": tlsService,
}

const (
	tlsService    = "SSLContext"
	suitesService = "cipher suites"
	// templatesService are the keys of Tink, by name.
	templatesService = "KeyTemplates"
	tink             = "google/crypto/tink/"
)

// call gives a meaning to the calls about cryptography and returns their result.
func (in *interpreter) call(m *method, pc int, owner, name string, params []string, desc string, this value, args []value) value {
	str := len(params) > 0 && params[0] == "Ljava/lang/String;"
	if s := services[owner]; s != "" && name == "getInstance" && str {
		o := in.object(m, pc, "", s)
		in.name(o, m, args[0])
		return value{objs: []*object{o}}
	}
	if this.text != nil && strings.HasPrefix(owner, "java/lang/StringBu") {
		switch {
		case name == "<init>" && !str:
			return value{}
		case name == "<init>" || name == "append" && len(args) == 1:
			this.text.add(args[0])
			return this
		case name == "toString":
			return this.text.value()
		case name != "length" && name != "charAt":
			this.text.partial = true
			return this
		}
		return value{}
	}
	if strings.HasSuffix(owner, tink+templatesService) && name == "get" && str {
		o := in.object(m, pc, "", templatesService)
		o.api = owner + "." + name
		in.name(o, m, args[0])
		return value{}
	}
	if owner == in.class.name {
		var out value
		for _, s := range in.sinks[name+desc] {
			if s.param < len(args) {
				o := in.object(m, pc, "/"+s.service, s.service)
				o.as = s.as
				in.name(o, m, args[s.param])
				in.called[name+desc] = true
				out.objs = add(out.objs, o)
			}
		}
		return out
	}
	if name != "<init>" { // that is counted where the object is created
		in.use(m, pc, owner)
	}
	in.library(m, pc, owner, name, params, args)
	switch {
	case specs[owner] && name == "<init>" && len(args) > 0:
		for _, o := range this.objs {
			o.curves = add(o.curves, args[0].strs...)
			o.sizes = add(o.sizes, args[0].ints...)
		}
	case strings.HasSuffix(owner, "/ECNamedCurveTable") && str: // Bouncy Castle
		o := in.object(m, pc, "", "")
		o.curves = add(o.curves, args[0].strs...)
		return value{objs: []*object{o}}
	case (name == "initialize" || name == "init") && len(args) > 0 && (services[owner] == "KeyPairGenerator" || services[owner] == "KeyGenerator"):
		for _, o := range this.objs {
			o.sizes = add(o.sizes, args[0].ints...)
			for _, spec := range args[0].objs {
				o.sizes, o.curves = add(o.sizes, spec.sizes...), add(o.curves, spec.curves...)
			}
		}
	case strings.HasPrefix(owner, "javax/net/ssl/") && len(args) == 1 && args[0].arr != nil:
		switch name {
		case "setEnabledProtocols", "setProtocols":
			in.name(in.object(m, pc, "", tlsService), m, value{strs: args[0].arr.strs})
		case "setEnabledCipherSuites", "setCipherSuites":
			in.name(in.object(m, pc, "", suitesService), m, value{strs: args[0].arr.strs})
		}
	}
	return value{}
}

// use records a class of a library that may implement an algorithm.
func (in *interpreter) use(m *method, pc int, class string) {
	if strings.Contains(class, "bouncycastle/") || strings.Contains(class, tink) {
		key := m.name + m.desc + "@" + strconv.Itoa(pc)
		in.uses[key] = &object{names: []string{class}, api: class, method: m, line: m.line(pc)}
	}
}

// library gives a meaning to what a class takes from the libraries that kb.JavaAPI knows: a
// method, or a static field if params is nil.
func (in *interpreter) library(m *method, pc int, owner, name string, params []string, args []value) {
	root, ok := in.roots[owner]
	if !ok {
		root = kb.JavaRoot(owner)
		in.roots[owner] = root
	}
	if root == "" || root == in.root {
		return
	}
	if name == "<init>" {
		name = "new"
	}
	u, ok := kb.JavaAPI(owner, name)
	if !ok {
		return
	}
	key := m.name + m.desc + "@" + strconv.Itoa(pc)
	if u.Algs == nil && u.Name != "" {
		u.Algs = kb.Names(u.As, u.Name)
	}
	if u.Algs != nil {
		in.uses[key+"+"] = &object{names: []string{owner + "." + name}, api: owner + "." + name, algs: u.Algs, method: m, line: m.line(pc)}
		return
	}
	if u.Name != "" { // a version of TLS
		o := in.object(m, pc, "", tlsService)
		o.names, o.api = add(o.names, u.Name), owner+"."+name
		return
	}
	if u.Arg >= len(args) || !slices.Contains([]string{"Ljava/lang/String;", "[Ljava/lang/String;"}, params[u.Arg]) {
		return // another method with the same name: its constant is seen where it is taken
	}
	o := in.object(m, pc, "", kb.Service(u.As))
	o.as, o.quiet, o.api = u.As, u.Quiet, owner+"."+name
	v := args[u.Arg]
	if v.arr != nil {
		v = value{strs: v.arr.strs}
	}
	in.name(o, m, v)
}

// compared tells whether the constant taken at pc is only a case of a switch.
func (in *interpreter) compared(m *method, pc int) bool {
	next := pc + 3
	if next+2 >= len(m.code) || m.code[next] != 182 {
		return false
	}
	_, name, _ := in.class.member(int(m.code[next+1])<<8 | int(m.code[next+2]))
	return name == "ordinal"
}
