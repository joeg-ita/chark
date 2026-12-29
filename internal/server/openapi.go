package server

import (
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/version"
	"github.com/joeg-ita/chark/pkg/api"
)

type object = map[string]any

var pathParam = regexp.MustCompile(`\{(\w+)\}`)

// openAPI describes the routes in OpenAPI 3.1. Being generated from the table and from the
// types of pkg/api, it cannot disagree with the server.
func openAPI(routes []route) object {
	g := generator{schemas: object{}}
	problem := object{"description": "Error", "content": object{"application/problem+json": object{"schema": g.schema(reflect.TypeFor[api.Problem]())}}}
	paths := object{}
	for _, rt := range routes {
		op := object{"summary": rt.summary, "operationId": operationID(rt)}
		status := rt.status
		if status == 0 {
			status = http.StatusOK
		}
		ok := object{"description": http.StatusText(status)}
		if rt.out != nil {
			ok["content"] = object{"application/json": object{"schema": g.schema(reflect.TypeOf(rt.out))}}
		}
		if rt.report {
			ok["content"] = object{"*/*": object{"schema": object{}}}
		}
		op["responses"] = object{strconv.Itoa(status): ok, "default": problem}
		if rt.in != nil {
			content := object{"application/json": object{"schema": g.schema(reflect.TypeOf(rt.in))}}
			if rt.upload != nil {
				content["multipart/form-data"] = object{"schema": object{"type": "object", "required": []any{"request", "artifact"}, "properties": object{
					"request": g.schema(reflect.TypeOf(rt.upload)), "artifact": object{"type": "string", "contentMediaType": "application/octet-stream"}}}}
			}
			op["requestBody"] = object{"required": true, "content": content}
		}
		if rt.access == accessPublic {
			op["security"] = []any{}
		} else if rt.perm != "" {
			op["x-chark-permission"] = string(rt.perm)
		}
		params := []any{}
		for _, m := range pathParam.FindAllStringSubmatch(rt.path, -1) {
			params = append(params, object{"name": m[1], "in": "path", "required": true, "schema": object{"type": "string"}})
		}
		for _, n := range rt.query {
			t := "string"
			if n == "limit" {
				t = "integer"
			}
			params = append(params, object{"name": n, "in": "query", "schema": object{"type": t}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		item, _ := paths[rt.path].(object)
		if item == nil {
			item = object{}
			paths[rt.path] = item
		}
		item[strings.ToLower(rt.method)] = op
	}
	return object{
		"openapi":  "3.1.0",
		"info":     object{"title": "chark", "version": version.Version, "license": object{"name": "Apache 2.0", "identifier": "Apache-2.0"}},
		"paths":    paths,
		"security": []any{object{"bearer": []any{}}, object{"session": []any{}}},
		"components": object{
			"schemas": g.schemas,
			"securitySchemes": object{"bearer": object{"type": "http", "scheme": "bearer", "description": "Session token or API key"},
				"session": object{"type": "apiKey", "in": "cookie", "name": sessionCookie, "description": "Of the web interface: only for requests of its pages"}},
		},
	}
}

func operationID(rt route) string {
	id := strings.ToLower(rt.method)
	for _, part := range strings.FieldsFunc(strings.TrimPrefix(rt.path, api.Prefix), func(r rune) bool { return strings.ContainsRune("/{}.", r) }) {
		id += strings.ToUpper(part[:1]) + part[1:]
	}
	return id
}

type generator struct{ schemas object }

// schema returns the JSON schema of a type; structs are added to the components.
func (g generator) schema(t reflect.Type) object {
	switch {
	case t == reflect.TypeFor[time.Time]():
		return object{"type": "string", "format": "date-time"}
	case t == reflect.TypeFor[json.RawMessage]():
		return object{}
	}
	switch t.Kind() {
	case reflect.Pointer:
		return g.schema(t.Elem())
	case reflect.String:
		return object{"type": "string"}
	case reflect.Bool:
		return object{"type": "boolean"}
	case reflect.Int, reflect.Int64:
		return object{"type": "integer"}
	case reflect.Slice:
		return object{"type": "array", "items": g.schema(t.Elem())}
	case reflect.Map:
		return object{"type": "object", "additionalProperties": g.schema(t.Elem())}
	case reflect.Interface:
		return object{}
	case reflect.Struct:
		g.addStruct(t)
		return object{"$ref": "#/components/schemas/" + t.Name()}
	}
	panic("openapi: unsupported type " + t.String())
}

func (g generator) addStruct(t reflect.Type) {
	if _, ok := g.schemas[t.Name()]; ok {
		return
	}
	props, required := object{}, []any{}
	g.schemas[t.Name()] = object{"type": "object", "properties": props, "additionalProperties": false}
	for _, f := range reflect.VisibleFields(t) {
		if f.Anonymous { // its fields are promoted, as in the JSON
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		p := g.schema(f.Type)
		if e := f.Tag.Get("enum"); e != "" {
			p["enum"] = strings.Split(e, ",")
		}
		props[name] = p
		if !strings.Contains(opts, "omitempty") {
			required = append(required, name)
		}
	}
	if len(required) > 0 {
		g.schemas[t.Name()].(object)["required"] = required
	}
}
