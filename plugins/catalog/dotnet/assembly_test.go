package dotnet

import (
	"bytes"
	"context"
	"debug/pe"
	"encoding/binary"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// assembly builds a library with the texts of its version; managed is false for a native one.
func assembly(t *testing.T, managed bool, texts ...string) []byte {
	t.Helper()
	res := append(make([]byte, 6), wide("VS_VERSION_INFO")...)
	for i := 0; i < len(texts); i += 2 {
		for len(res)%4 != 0 {
			res = append(res, 0)
		}
		key, value := wide(texts[i]+"\x00"), wide(texts[i+1]+"\x00")
		res = binary.LittleEndian.AppendUint16(res, uint16(6+len(key)+len(value)))
		res = binary.LittleEndian.AppendUint16(res, uint16(len(value)/2))
		res = binary.LittleEndian.AppendUint16(res, 1)
		start := len(res) - 6
		res = append(res, key...)
		for (len(res)-start)%4 != 0 {
			res = append(res, 0)
		}
		res = append(res, value...)
	}
	opt := pe.OptionalHeader64{Magic: 0x20b, NumberOfRvaAndSizes: 16}
	if managed {
		opt.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] = pe.DataDirectory{VirtualAddress: 0x2000, Size: 72}
	}
	const headers = 0x40 + 4 + 20 + 240 + 40
	section := pe.SectionHeader32{Name: [8]uint8{'.', 'r', 's', 'r', 'c'}, VirtualSize: uint32(len(res)), SizeOfRawData: uint32(len(res)), PointerToRawData: headers}
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40)
	var out bytes.Buffer
	out.Write(dos)
	out.WriteString("PE\x00\x00")
	for _, v := range []any{pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1, SizeOfOptionalHeader: 240}, opt, section, res} {
		if err := binary.Write(&out, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func TestAssembly(t *testing.T) {
	microsoft := []string{"CompanyName", "Microsoft Corporation", "InternalName", "System.Text.Json.dll", "ProductVersion", "10.0.14+abc123"}
	for _, c := range []struct {
		name          string
		content       []byte
		siblings      map[string][]byte
		purl, version string
		n             int
	}{
		{"m/System.Text.Json.dll", assembly(t, true, microsoft...), nil, "pkg:nuget/System.Text.Json@10.0.14", "10.0.14", 1},
		{"m/system.text.json.dll", assembly(t, true, microsoft...), nil, "pkg:nuget/System.Text.Json@10.0.14", "10.0.14", 1},
		{"m/System.Fake.dll", assembly(t, true, "CompanyName", "Acme", "ProductVersion", "1.2.3"), nil, "", "1.2.3", 1},
		{"m/Shop.dll", assembly(t, true, "ProductVersion", "today"), nil, "", "", 1},
		{"m/Native.dll", assembly(t, false, microsoft...), nil, "", "", 0},
		{"m/Broken.dll", []byte("MZ broken"), nil, "", "", 0},
		{"m/System.Text.Json.dll", assembly(t, true, microsoft...), map[string][]byte{"m/app.deps.json": nil}, "", "", 0},
		{"p/lib/net8.0/System.Text.Json.dll", assembly(t, true, microsoft...), map[string][]byte{"p/system.text.json.nuspec": nil}, "", "", 0},
	} {
		in := plugintest.NewInput(c.name, c.content, c.siblings)
		if !(cataloger{}).Match(in.File()) {
			t.Errorf("%s: not matched", c.name)
		}
		part, err := cataloger{}.Catalog(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if part == nil {
			part = &model.Partial{}
		}
		if len(part.Components) != c.n || c.n == 1 && (part.Components[0].PURL != c.purl || part.Components[0].Version != c.version) {
			t.Errorf("%s: %+v", c.name, part.Components)
		}
	}
	if (cataloger{}).Match(plugintest.NewInput("fr/a.resources.dll", []byte("MZ"), nil).File()) {
		t.Error("the translations are not libraries")
	}
}

func TestSpecWithoutVersion(t *testing.T) {
	part, err := cataloger{}.Catalog(context.Background(), plugintest.NewInput("a.nuspec", []byte(`<package><metadata><id>a</id><version>0.0.0</version></metadata></package>`), nil))
	if err != nil || len(part.Components) != 1 || part.Components[0].Version != "" {
		t.Errorf("%+v, %v", part, err)
	}
}
