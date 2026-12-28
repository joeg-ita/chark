// Package rpmdb reads the packages installed according to the database of RPM, in the formats
// that the distributions have used: Berkeley DB, NDB and SQLite. The files are not trusted:
// nothing is read outside of them, and no page more than once.
package rpmdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Package is an installed package.
type Package struct {
	Name, Version, Release, Arch string
	Epoch                        uint32
	License, Vendor, SourceRPM   string
	// Module is the stream of the module that the package is part of, "" for none.
	Module string
	Files  []string // absolute
}

// EVR is [epoch:]version-release.
func (p Package) EVR() string {
	v := p.Version + "-" + p.Release
	if p.Epoch > 0 {
		v = fmt.Sprintf("%d:%s", p.Epoch, v)
	}
	return v
}

var errFormat = errors.New("not a database of RPM, or a damaged one")

// maxHeader is more than the header of a package with a million files.
const maxHeader = 256 << 20

// Read returns the packages of a database.
func Read(r io.ReaderAt, size int64) ([]Package, error) {
	f := file{r: r, size: size}
	head, err := f.at(0, 32)
	if err != nil {
		return nil, errFormat
	}
	var headers [][]byte
	switch {
	case bytes.HasPrefix(head, []byte("SQLite format 3\x00")):
		headers, err = f.sqlite()
	case bytes.HasPrefix(head, []byte("RpmP")):
		headers, err = f.ndb()
	case binary.LittleEndian.Uint32(head[12:]) == bdbMagic:
		headers, err = f.bdb(binary.LittleEndian)
	case binary.BigEndian.Uint32(head[12:]) == bdbMagic:
		headers, err = f.bdb(binary.BigEndian)
	default:
		return nil, errFormat
	}
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, h := range headers {
		p, err := parse(h)
		if err != nil {
			return nil, err
		}
		if p.Name != "" && p.Name != "gpg-pubkey" { // the keys that sign the packages are listed as packages
			out = append(out, p)
		}
	}
	return out, nil
}

type file struct {
	r    io.ReaderAt
	size int64
}

func (f file) at(off, n int64) ([]byte, error) {
	if off < 0 || n < 0 || n > maxHeader || off > f.size-n {
		return nil, errFormat
	}
	b := make([]byte, n)
	if _, err := f.r.ReadAt(b, off); err != nil && err != io.EOF {
		return nil, err
	}
	return b, nil
}

// pager reads pages, each of them once: a loop is an error.
type pager struct {
	file
	pageSize int64
	first    uint32 // number of the page at the beginning of the file
	seen     map[uint32]bool
}

func (p *pager) page(n uint32) ([]byte, error) {
	if n < p.first || p.seen[n] {
		return nil, errFormat
	}
	p.seen[n] = true
	return p.at(int64(n-p.first)*p.pageSize, p.pageSize)
}

func validPageSize(n int64) bool { return n >= 512 && n <= 65536 && n&(n-1) == 0 }

const (
	bdbMagic    = 0x00061561 // a hash
	bdbHeader   = 26
	bdbOverflow = 7
)

// bdb reads the values of a hash of Berkeley DB, which are in every page of the buckets.
func (f file) bdb(order binary.ByteOrder) ([][]byte, error) {
	head, err := f.at(0, 512)
	if err != nil {
		return nil, err
	}
	p := &pager{file: f, pageSize: int64(order.Uint32(head[20:])), seen: map[uint32]bool{}}
	if !validPageSize(p.pageSize) || head[24] != 0 { // encrypted
		return nil, errFormat
	}
	var out [][]byte
	for n := uint32(1); int64(n) < f.size/p.pageSize; n++ {
		typ, err := f.at(int64(n)*p.pageSize+25, 1)
		if err != nil {
			return nil, err
		}
		if typ[0] != 2 && typ[0] != 13 { // buckets, unsorted or sorted
			continue
		}
		page, err := p.page(n)
		if err != nil {
			return nil, err
		}
		entries := int(order.Uint16(page[20:]))
		if bdbHeader+2*entries > len(page) {
			return nil, errFormat
		}
		offset := func(i int) int { return int(order.Uint16(page[bdbHeader+2*i:])) }
		for i := 1; i < entries; i += 2 { // key, value, key, value…
			from, to := offset(i), offset(i-1)
			if from >= to || to > len(page) {
				return nil, errFormat
			}
			item := page[from:to]
			switch {
			case item[0] == 1 && len(item) > 16: // in the page; the first record is only a counter
				out = append(out, item[1:])
			case item[0] == 3 && len(item) >= 12: // in pages of its own
				v, err := p.chain(order.Uint32(item[4:]), int64(order.Uint32(item[8:])), func(b []byte) (uint32, []byte, bool) {
					n := int(order.Uint16(b[22:]))
					return order.Uint32(b[16:]), b[min(bdbHeader, len(b)):min(bdbHeader+n, len(b))], b[25] == bdbOverflow
				})
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
		}
	}
	return out, nil
}

// chain joins the pages of a value of a known length. split returns what a page has: the
// number of the next one and the content.
func (p *pager) chain(n uint32, size int64, split func([]byte) (next uint32, content []byte, ok bool)) ([]byte, error) {
	if size > min(p.size, maxHeader) {
		return nil, errFormat
	}
	out := make([]byte, 0, size)
	for int64(len(out)) < size {
		b, err := p.page(n)
		if err != nil {
			return nil, err
		}
		next, content, ok := split(b)
		if !ok || len(content) == 0 {
			return nil, errFormat
		}
		out = append(out, content[:min(int64(len(content)), size-int64(len(out)))]...)
		n = next
	}
	return out, nil
}

// ndb reads the format of SUSE: a list of slots, each with the position of a package.
func (f file) ndb() ([][]byte, error) {
	const pageSize, slotSize, block = 4096, 16, 16
	le := binary.LittleEndian
	head, err := f.at(0, 32)
	if err != nil {
		return nil, err
	}
	slots, err := f.at(32, int64(le.Uint32(head[12:]))*pageSize-32)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	total := int64(0)
	for ; len(slots) >= slotSize; slots = slots[slotSize:] {
		if !bytes.HasPrefix(slots, []byte("Slot")) {
			return nil, errFormat
		}
		index, at := le.Uint32(slots[4:]), int64(le.Uint32(slots[8:]))*block
		if index == 0 { // free
			continue
		}
		h, err := f.at(at, 16)
		if err != nil {
			return nil, err
		}
		size := int64(le.Uint32(h[12:]))
		if total += size; !bytes.HasPrefix(h, []byte("BlbS")) || le.Uint32(h[4:]) != index || total > f.size {
			return nil, errFormat
		}
		b, err := f.at(at+16, size)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// sqlite reads the table Packages (hnum INTEGER PRIMARY KEY, blob BLOB).
func (f file) sqlite() ([][]byte, error) {
	head, err := f.at(0, 100)
	if err != nil {
		return nil, err
	}
	size := int64(binary.BigEndian.Uint16(head[16:]))
	if size == 1 {
		size = 65536
	}
	usable := int(size) - int(head[20])
	if !validPageSize(size) || usable < 480 {
		return nil, errFormat
	}
	t := &sqlite{pager{file: f, pageSize: size, first: 1, seen: map[uint32]bool{}}, usable}
	root := int64(0)
	if err := t.rows(1, 0, func(r [][]byte) error { // sqlite_schema: type, name, tbl_name, rootpage, sql
		if len(r) >= 4 && string(r[0]) == "table" && string(r[1]) == "Packages" {
			for _, b := range r[3] {
				root = root<<8 | int64(b)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if root < 2 || root > 1<<32-1 {
		return nil, errFormat
	}
	var out [][]byte
	err = t.rows(uint32(root), 0, func(r [][]byte) error {
		if len(r) != 2 {
			return errFormat
		}
		out = append(out, r[1])
		return nil
	})
	return out, err
}

type sqlite struct {
	pager
	usable int // bytes of a page
}

// varint returns a number and what follows it; ok is false if b ends before.
func varint(b []byte) (v uint64, rest []byte, ok bool) {
	for i := range min(9, len(b)) {
		if i == 8 {
			return v<<8 | uint64(b[i]), b[9:], true
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, b[i+1:], true
		}
	}
	return 0, nil, false
}

// rows visits the tree of a table from a page.
func (t *sqlite) rows(n uint32, depth int, fn func([][]byte) error) error {
	page, err := t.page(n)
	if err != nil || depth > 30 {
		return errors.Join(errFormat, err)
	}
	head := page
	if n == 1 {
		head = page[100:]
	}
	size := 8
	if head[0] == 5 {
		size = 12
	} else if head[0] != 13 {
		return errFormat
	}
	cells := int(binary.BigEndian.Uint16(head[3:]))
	if size+2*cells > len(head) {
		return errFormat
	}
	for i := range cells {
		at := int(binary.BigEndian.Uint16(head[size+2*i:]))
		if at+4 > t.usable {
			return errFormat
		}
		if size == 12 { // the page on the left
			if err := t.rows(binary.BigEndian.Uint32(page[at:]), depth+1, fn); err != nil {
				return err
			}
			continue
		}
		b, err := t.payload(page[at:t.usable])
		if err != nil {
			return err
		}
		r, err := record(b)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	if size == 12 {
		return t.rows(binary.BigEndian.Uint32(head[8:]), depth+1, fn)
	}
	return nil
}

// payload returns the content of a cell, which may go on in other pages.
func (t *sqlite) payload(cell []byte) ([]byte, error) {
	size, rest, ok := varint(cell)
	if ok {
		_, rest, ok = varint(rest) // the key
	}
	if !ok || size > uint64(min(t.size, maxHeader)) {
		return nil, errFormat
	}
	local, u := int(size), t.usable
	if local > u-35 {
		least := (u-12)*32/255 - 23
		local = least + (int(size)-least)%(u-4)
		if local > u-35 {
			local = least
		}
	}
	if local == int(size) {
		if len(rest) < local {
			return nil, errFormat
		}
		return rest[:local], nil
	}
	if len(rest) < local+4 {
		return nil, errFormat
	}
	more, err := t.chain(binary.BigEndian.Uint32(rest[local:]), int64(size)-int64(local), func(b []byte) (uint32, []byte, bool) {
		return binary.BigEndian.Uint32(b), b[4:u], true
	})
	return append(bytes.Clone(rest[:local]), more...), err
}

// record splits the columns of a row. The numbers are left in bytes.
func record(b []byte) ([][]byte, error) {
	size, _, ok := varint(b)
	if !ok || size > uint64(len(b)) {
		return nil, errFormat
	}
	head, body := b[:size], b[size:]
	_, head, _ = varint(head)
	var out [][]byte
	for len(head) > 0 {
		var typ uint64
		if typ, head, ok = varint(head); !ok {
			return nil, errFormat
		}
		n := uint64(0)
		switch {
		case typ >= 12:
			n = (typ - 12) / 2
		case typ <= 7:
			n = []uint64{0, 1, 2, 3, 4, 6, 8, 8}[typ]
		}
		if n > uint64(len(body)) {
			return nil, errFormat
		}
		out = append(out, body[:n])
		body = body[n:]
	}
	return out, nil
}

// Tags of the header of a package.
const (
	tagName       = 1000
	tagVersion    = 1001
	tagRelease    = 1002
	tagEpoch      = 1003
	tagVendor     = 1011
	tagLicense    = 1014
	tagArch       = 1022
	tagSourceRPM  = 1044
	tagDirIndexes = 1116
	tagBaseNames  = 1117
	tagDirNames   = 1118
	tagModule     = 5096
)

// parse reads a header: how many entries and bytes it has, the entries, then the data.
func parse(b []byte) (p Package, err error) {
	be := binary.BigEndian
	if len(b) < 8 {
		return p, errFormat
	}
	n, size := int64(be.Uint32(b)), int64(be.Uint32(b[4:]))
	if n*16+size > int64(len(b)-8) {
		return p, errFormat
	}
	entries, data := b[8:8+n*16], b[8+n*16:8+n*16+size]
	var bases, dirs []string
	var indexes []uint32
	text := map[uint32]*string{tagName: &p.Name, tagVersion: &p.Version, tagRelease: &p.Release, tagVendor: &p.Vendor, tagLicense: &p.License,
		tagArch: &p.Arch, tagSourceRPM: &p.SourceRPM, tagModule: &p.Module}
	for ; len(entries) > 0; entries = entries[16:] {
		tag, typ, offset, count := be.Uint32(entries), be.Uint32(entries[4:]), be.Uint32(entries[8:]), int(be.Uint32(entries[12:]))
		if uint64(offset) > uint64(len(data)) {
			return p, errFormat
		}
		d := data[offset:]
		switch tag {
		case tagEpoch, tagDirIndexes:
			if typ != 4 || count > len(d)/4 {
				return p, errFormat
			}
			for i := range count {
				indexes = append(indexes, be.Uint32(d[4*i:]))
			}
			if tag == tagEpoch && count > 0 {
				p.Epoch, indexes = indexes[len(indexes)-count], indexes[:len(indexes)-count]
			}
		case tagBaseNames, tagDirNames:
			ss, ok := texts(d, count)
			if !ok {
				return p, errFormat
			}
			if tag == tagBaseNames {
				bases = ss
			} else {
				dirs = ss
			}
		default:
			if s := text[tag]; s != nil {
				ss, ok := texts(d, 1)
				if !ok {
					return p, errFormat
				}
				*s = ss[0]
			}
		}
	}
	if len(bases) != len(indexes) {
		return p, errFormat
	}
	for i, base := range bases {
		if int64(indexes[i]) >= int64(len(dirs)) {
			return p, errFormat
		}
		p.Files = append(p.Files, path.Join(dirs[indexes[i]], base))
	}
	return p, nil
}

// texts reads some strings, each ended by a zero.
func texts(b []byte, n int) ([]string, bool) {
	if n > len(b) {
		return nil, false
	}
	out := make([]string, 0, n)
	for range n {
		s, rest, ok := bytes.Cut(b, []byte{0})
		if !ok {
			return nil, false
		}
		out = append(out, strings.ToValidUTF8(string(s), "?"))
		b = rest
	}
	return out, true
}
