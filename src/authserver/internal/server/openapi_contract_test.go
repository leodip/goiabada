package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/brandasset"
	"github.com/leodip/goiabada/authserver/internal/brandthemes"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/guard"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Holds the embedded web/openapi.yaml (served at GET /openapi.yaml) to the real router and
// core/api DTOs: route coverage both ways, path parameter names, present and unique operationIds
// (OpenAPI 3.0.3 §4.7.10), component schema properties and response required lists against
// core/api json tags, and descriptions on in-place responses (§4.7.17).

const (
	openAPIRouteFloor            = 90
	openAPISchemaFloor           = 100
	openAPIResponseSchemaFloor   = 50
	openAPIPutRequestSchemaFloor = 50
	openAPIInPlaceResponseFloor  = 100
)

var (
	// All eight HTTP method fields an OpenAPI 3.0.3 Path Item Object (§4.7.9) can hold.
	openAPIMethods = map[string]bool{
		"get": true, "put": true, "post": true, "delete": true,
		"options": true, "head": true, "patch": true, "trace": true,
	}
	// GET routes outside /api/v1 that openapi.yaml describes for callers.
	documentedPublicRoutes = []string{
		"/client/logo/{clientIdentifier}", "/api/public/settings",
		brandthemes.StylesheetRoute, brandthemes.ColorsStylesheetRoute, brandasset.Route,
	}
	// The three deliberate pairings where a published schema name differs from its core/api struct.
	schemaStructNames = map[string]string{
		"CreateUserRequest": "CreateUserAdminRequest",
		"RedirectURI":       "RedirectURIResponse",
		"WebOrigin":         "WebOriginResponse",
	}
	pathParam = regexp.MustCompile(`\{[^}]*\}`)
)

type openAPIDocument struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas   map[string]yaml.Node `yaml:"schemas"`
		Responses map[string]yaml.Node `yaml:"responses"`
	} `yaml:"components"`
}

type walkedRoute struct{ method, path, key string }
type specOperation struct {
	method, path, key, operationID string
	node                           yaml.Node
}

func routeKey(method, path string) string {
	return method + " " + pathParam.ReplaceAllString(path, "{}")
}
func isAPIV1Path(path string) bool { return path == "/api/v1" || strings.HasPrefix(path, "/api/v1/") }
func aliasOrSelf(aliases map[string]string, name string) string {
	if alias := aliases[name]; alias != "" {
		return alias
	}
	return name
}

// specDocument parses the embedded openapi.yaml; shared with openapi_connected_clients_test.go.
func specDocument(t *testing.T) *openAPIDocument {
	t.Helper()
	return mustParseSpec(t, web.OpenAPISpec())
}

func mustParseSpec(t *testing.T, raw []byte) *openAPIDocument {
	t.Helper()
	var doc openAPIDocument
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	return &doc
}

func walkRoutes(router *routing.Router) []walkedRoute {
	var routes []walkedRoute
	_ = router.Walk(func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		m := strings.ToLower(method)
		routes = append(routes, walkedRoute{m, route, routeKey(m, route)})
		return nil
	})
	return routes
}

func forEachMapping(n *yaml.Node, fn func(key string, val *yaml.Node)) {
	if n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	for i := 0; n != nil && n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
		fn(n.Content[i].Value, n.Content[i+1])
	}
}

func yamlMapField(n *yaml.Node, key string) (found *yaml.Node) {
	forEachMapping(n, func(k string, v *yaml.Node) {
		if k == key {
			found = v
		}
	})
	return found
}

func yamlString(n *yaml.Node) string {
	if n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" {
		return n.Value
	}
	return ""
}

func yamlBool(n *yaml.Node) bool {
	if n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!bool" && n.Value == "true"
}

func specOperations(doc *openAPIDocument) []specOperation {
	var ops []specOperation
	for _, path := range slices.Sorted(maps.Keys(doc.Paths)) {
		for _, method := range slices.Sorted(maps.Keys(doc.Paths[path])) {
			if !openAPIMethods[method] {
				continue
			}
			node := doc.Paths[path][method]
			ops = append(ops, specOperation{method, path, routeKey(method, path), yamlString(yamlMapField(&node, "operationId")), node})
		}
	}
	return ops
}

func routeCoverageFindings(routes []walkedRoute, ops []specOperation, publicRoutes []string) ([]string, int) {
	routed, documented := map[string]bool{}, map[string]bool{}
	for _, op := range ops {
		documented[op.key] = true
	}
	var findings []string
	checked := 0
	for _, r := range routes {
		routed[r.key] = true
		if isAPIV1Path(r.path) || (r.method == "get" && slices.Contains(publicRoutes, r.path)) {
			checked++
			if !documented[r.key] {
				findings = append(findings, fmt.Sprintf("%s %s is registered on the router but not in openapi.yaml", strings.ToUpper(r.method), r.path))
			}
		}
	}
	for _, op := range ops {
		if !routed[op.key] {
			findings = append(findings, fmt.Sprintf("openapi.yaml describes %s (%s %s), which the router does not register", op.operationID, strings.ToUpper(op.method), op.path))
		}
	}
	for _, path := range publicRoutes {
		if !routed[routeKey("get", path)] {
			findings = append(findings, fmt.Sprintf("documentedPublicRoutes lists GET %s, which the router does not register", path))
		}
	}
	slices.Sort(findings)
	return findings, checked
}

func pathParameterNameFindings(routes []walkedRoute, ops []specOperation) ([]string, int) {
	byKey := map[string][]specOperation{}
	for _, op := range ops {
		byKey[op.key] = append(byKey[op.key], op)
	}
	var findings []string
	joined := 0
	for _, r := range routes {
		for _, op := range byKey[r.key] {
			joined++
			if op.path != r.path {
				findings = append(findings, fmt.Sprintf("%s %s is %s in openapi.yaml (%s): name the spec's path parameters as the router does", strings.ToUpper(r.method), r.path, op.path, op.operationID))
			}
		}
	}
	slices.Sort(findings)
	return findings, joined
}

func operationIDFindings(ops []specOperation) ([]string, int) {
	carriers := map[string][]string{}
	var findings []string
	for _, op := range ops {
		label := strings.ToUpper(op.method) + " " + op.path
		if id := strings.TrimSpace(op.operationID); id == "" {
			findings = append(findings, fmt.Sprintf("openapi.yaml: %s has no operationId", label))
		} else {
			carriers[id] = append(carriers[id], label)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(carriers)) {
		if ops := carriers[id]; len(ops) > 1 {
			slices.Sort(ops)
			findings = append(findings, fmt.Sprintf("openapi.yaml: operationId %s names %d operations, %s: give each its own", id, len(ops), strings.Join(ops, " and ")))
		}
	}
	slices.Sort(findings)
	return findings, len(ops)
}

type structFieldMeta struct {
	omitempty bool
	putTag    string
}

// structFieldMetas reads every package-level struct in dir and returns wire field name -> metadata.
func structFieldMetas(t *testing.T, dir string) map[string]map[string]structFieldMeta {
	t.Helper()
	sources, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)
	own, embeds := map[string]map[string]structFieldMeta{}, map[string][]string{}
	for _, path := range sources {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, pErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		require.NoError(t, pErr)
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.TYPE {
				for _, spec := range gen.Specs {
					ts := spec.(*ast.TypeSpec)
					if st, ok := ts.Type.(*ast.StructType); ok {
						fields := map[string]structFieldMeta{}
						for _, f := range st.Fields.List {
							if len(f.Names) == 0 {
								if id, ok := f.Type.(*ast.Ident); ok {
									embeds[ts.Name.Name] = append(embeds[ts.Name.Name], id.Name)
								}
							} else if name, meta, ok := parseStructFieldMeta(f); ok {
								fields[name] = meta
							}
						}
						own[ts.Name.Name] = fields
					}
				}
			}
		}
	}
	var flatten func(string) map[string]structFieldMeta
	out := make(map[string]map[string]structFieldMeta, len(own))
	flatten = func(name string) map[string]structFieldMeta {
		if flat, ok := out[name]; ok {
			return flat
		}
		flat := map[string]structFieldMeta{}
		for _, e := range embeds[name] {
			maps.Copy(flat, flatten(e))
		}
		maps.Copy(flat, own[name])
		out[name] = flat
		return flat
	}
	for name := range own {
		flatten(name)
	}
	return out
}

// structFields reads every package-level struct in dir and returns wire field name -> omitempty.
func structFields(t *testing.T, dir string) map[string]map[string]bool {
	t.Helper()
	metas := structFieldMetas(t, dir)
	out := make(map[string]map[string]bool, len(metas))
	for structName, fields := range metas {
		omits := make(map[string]bool, len(fields))
		for wire, meta := range fields {
			omits[wire] = meta.omitempty
		}
		out[structName] = omits
	}
	return out
}

// structPutTags reads every package-level struct in dir and returns wire field name -> put tag.
func structPutTags(t *testing.T, dir string) map[string]map[string]string {
	t.Helper()
	metas := structFieldMetas(t, dir)
	out := make(map[string]map[string]string, len(metas))
	for structName, fields := range metas {
		tags := make(map[string]string, len(fields))
		for wire, meta := range fields {
			tags[wire] = meta.putTag
		}
		out[structName] = tags
	}
	return out
}

// parseStructFieldMeta reports a field's encoding/json wire name, omitempty flag, and put tag.
func parseStructFieldMeta(f *ast.Field) (name string, meta structFieldMeta, marshalled bool) {
	goName := f.Names[0].Name
	if !ast.IsExported(goName) {
		return "", structFieldMeta{}, false
	}
	if f.Tag != nil {
		if unquoted, err := strconv.Unquote(f.Tag.Value); err == nil {
			tag := reflect.StructTag(unquoted)
			meta.putTag = tag.Get("put")
			if raw, ok := tag.Lookup("json"); ok {
				tagged, opts, hasOpts := strings.Cut(raw, ",")
				if tagged == "-" && !hasOpts {
					return "", structFieldMeta{}, false
				}
				if tagged == "" {
					tagged = goName
				}
				meta.omitempty = slices.Contains(strings.Split(opts, ","), "omitempty")
				return tagged, meta, true
			}
		}
	}
	return goName, meta, true
}

func resolveSchema(schemas map[string]yaml.Node, name string, seen map[string]bool) (props, required map[string]bool, findings []string) {
	props, required, _, findings = resolveSchemaDetail(schemas, name, seen)
	return props, required, findings
}

func isEffectiveNullable(schemas map[string]yaml.Node, node *yaml.Node, seen map[string]bool) bool {
	if node == nil {
		return false
	}
	if refNode := yamlMapField(node, "$ref"); refNode != nil {
		if ref, ok := strings.CutPrefix(refNode.Value, "#/components/schemas/"); ok {
			if seen[ref] {
				return false
			}
			target, defined := schemas[ref]
			if !defined {
				return false
			}
			nextSeen := make(map[string]bool, len(seen)+1)
			maps.Copy(nextSeen, seen)
			nextSeen[ref] = true
			return isEffectiveNullable(schemas, &target, nextSeen)
		}
		return false
	}
	typeNode := yamlMapField(node, "type")
	nullableNode := yamlMapField(node, "nullable")
	allOfNode := yamlMapField(node, "allOf")
	enumNode := yamlMapField(node, "enum")
	// OpenAPI 3.0.3 §4.7.24.2: nullable is meaningful only alongside type in the same Schema Object.
	if nullableNode != nil && yamlBool(nullableNode) && typeNode == nil {
		return false
	}
	if typeNode != nil && !yamlBool(nullableNode) {
		return false
	}
	// OpenAPI 3.0.3 §4.7.24.2: nullable does not extend an enum; null must be listed in enum as well.
	if enumNode != nil && enumNode.Kind == yaml.SequenceNode {
		hasNull := false
		for _, item := range enumNode.Content {
			if item.Kind == yaml.ScalarNode && item.Tag == "!!null" {
				hasNull = true
				break
			}
		}
		if !hasNull {
			return false
		}
	}
	if allOfNode != nil && allOfNode.Kind == yaml.SequenceNode && len(allOfNode.Content) > 0 {
		for _, member := range allOfNode.Content {
			if !isEffectiveNullable(schemas, member, seen) {
				return false
			}
		}
		return true
	}
	return typeNode != nil && yamlBool(nullableNode)
}

func resolveSchemaDetail(schemas map[string]yaml.Node, name string, seen map[string]bool) (props, required, nullable map[string]bool, findings []string) {
	props, required, nullable = map[string]bool{}, map[string]bool{}, map[string]bool{}
	node, defined := schemas[name]
	if seen[name] || !defined {
		return props, required, nullable, nil
	}
	seen[name] = true
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		forEachMapping(n, func(key string, val *yaml.Node) {
			switch key {
			case "properties":
				forEachMapping(val, func(p string, pNode *yaml.Node) {
					props[p] = true
					if isEffectiveNullable(schemas, pNode, map[string]bool{}) {
						nullable[p] = true
					}
				})
			case "required":
				for _, item := range val.Content {
					if val.Kind == yaml.SequenceNode {
						required[item.Value] = true
					}
				}
			case "allOf":
				for _, member := range val.Content {
					walk(member)
				}
			case "oneOf", "anyOf":
				findings = append(findings, fmt.Sprintf("schema %s uses %s, which this check does not model", name, key))
			case "$ref":
				if ref, ok := strings.CutPrefix(val.Value, "#/components/schemas/"); ok {
					p, r, nul, sub := resolveSchemaDetail(schemas, ref, seen)
					maps.Copy(props, p)
					maps.Copy(required, r)
					maps.Copy(nullable, nul)
					findings = append(findings, sub...)
				}
			}
		})
	}
	walk(&node)
	return props, required, nullable, findings
}

func schemaPropertyFindings(doc *openAPIDocument, structs map[string]map[string]bool, aliases map[string]string) ([]string, int) {
	var findings []string
	paired, pairedSchema := 0, map[string]bool{}
	for _, schema := range slices.Sorted(maps.Keys(doc.Components.Schemas)) {
		props, _, f := resolveSchema(doc.Components.Schemas, schema, map[string]bool{})
		findings = append(findings, f...)
		structName := aliasOrSelf(aliases, schema)
		fields, ok := structs[structName]
		if !ok {
			findings = append(findings, fmt.Sprintf("the %s schema has no matching struct in src/core/api", schema))
			continue
		}
		paired++
		pairedSchema[structName] = true
		for _, field := range slices.Sorted(maps.Keys(fields)) {
			if !props[field] {
				findings = append(findings, fmt.Sprintf("api.%s marshals %q, which the %s schema does not declare", structName, field, schema))
			}
		}
		for _, prop := range slices.Sorted(maps.Keys(props)) {
			if _, ok := fields[prop]; !ok {
				findings = append(findings, fmt.Sprintf("the %s schema declares %q, which api.%s does not marshal", schema, prop, structName))
			}
		}
	}
	for _, structName := range slices.Sorted(maps.Keys(structs)) {
		if !pairedSchema[structName] {
			findings = append(findings, fmt.Sprintf("api.%s has no matching schema in openapi.yaml", structName))
		}
	}
	for _, schema := range slices.Sorted(maps.Keys(aliases)) {
		structName := aliases[schema]
		if _, ok := doc.Components.Schemas[schema]; !ok {
			findings = append(findings, fmt.Sprintf("schemaStructNames pairs %s with api.%s: no such schema", schema, structName))
		}
		if _, ok := structs[structName]; !ok {
			findings = append(findings, fmt.Sprintf("schemaStructNames pairs %s with api.%s: no such struct", schema, structName))
		}
		if _, same := structs[schema]; same {
			findings = append(findings, fmt.Sprintf("schemaStructNames pairs %s with api.%s: api.%s also exists", schema, structName, schema))
		}
	}
	slices.Sort(findings)
	return findings, paired
}

func collectRefs(n *yaml.Node, onSchema, onResponse func(string)) {
	if n == nil {
		return
	}
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && i+1 < len(n.Content) && child.Value == "$ref" {
			if name, ok := strings.CutPrefix(n.Content[i+1].Value, "#/components/schemas/"); ok {
				onSchema(name)
			} else if name, ok := strings.CutPrefix(n.Content[i+1].Value, "#/components/responses/"); ok && onResponse != nil {
				onResponse(name)
			}
		}
		collectRefs(child, onSchema, onResponse)
	}
}

func responseRequiredFindings(doc *openAPIDocument, structs map[string]map[string]bool, aliases map[string]string) ([]string, int) {
	fromResponse, fromRequest, seenResp := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var visitSchema func(map[string]bool, string)
	visitSchema = func(into map[string]bool, name string) {
		if node, ok := doc.Components.Schemas[name]; !into[name] && ok {
			into[name] = true
			collectRefs(&node, func(r string) { visitSchema(into, r) }, nil)
		}
	}
	var visitResp func(string)
	visitResp = func(name string) {
		if node, ok := doc.Components.Responses[name]; !seenResp[name] && ok {
			seenResp[name] = true
			collectRefs(&node, func(r string) { visitSchema(fromResponse, r) }, visitResp)
		}
	}
	for _, op := range specOperations(doc) {
		collectRefs(yamlMapField(&op.node, "responses"), func(r string) { visitSchema(fromResponse, r) }, visitResp)
		collectRefs(yamlMapField(&op.node, "requestBody"), func(r string) { visitSchema(fromRequest, r) }, nil)
	}
	var findings []string
	for _, schema := range slices.Sorted(maps.Keys(fromResponse)) {
		if fromRequest[schema] {
			findings = append(findings, fmt.Sprintf("schema %s is reached from both a response and a request body, so its required array would have to mean two different things at once: add it to this test deliberately rather than letting it be checked as a response", schema))
			continue
		}
		structName := aliasOrSelf(aliases, schema)
		fields, ok := structs[structName]
		if !ok {
			findings = append(findings, fmt.Sprintf("response schema %s is paired to no Go type in src/core/api", schema))
			continue
		}
		_, required, _ := resolveSchema(doc.Components.Schemas, schema, map[string]bool{})
		for _, wire := range slices.Sorted(maps.Keys(fields)) {
			if fields[wire] && required[wire] {
				findings = append(findings, fmt.Sprintf("the %s schema requires %q, but api.%s tags it omitempty", schema, wire, structName))
			} else if !fields[wire] && !required[wire] {
				findings = append(findings, fmt.Sprintf("the %s schema does not require %q, but api.%s emits it on every response", schema, wire, structName))
			}
		}
		for _, prop := range slices.Sorted(maps.Keys(required)) {
			if _, ok := fields[prop]; !ok {
				findings = append(findings, fmt.Sprintf("the %s schema requires %q, which api.%s does not marshal", schema, prop, structName))
			}
		}
	}
	slices.Sort(findings)
	return findings, len(fromResponse)
}

func putRequestRequiredFindings(doc *openAPIDocument, putTags map[string]map[string]string, aliases map[string]string) ([]string, int) {
	putSchemas := map[string]bool{}
	for _, op := range specOperations(doc) {
		if op.method != "put" {
			continue
		}
		collectRefs(yamlMapField(&op.node, "requestBody"), func(r string) { putSchemas[r] = true }, nil)
	}
	var findings []string
	for _, schema := range slices.Sorted(maps.Keys(putSchemas)) {
		structName := aliasOrSelf(aliases, schema)
		fields, ok := putTags[structName]
		if !ok {
			findings = append(findings, fmt.Sprintf("PUT request schema %s is paired to no Go type in src/core/api", schema))
			continue
		}
		_, required, nullable, resolveFindings := resolveSchemaDetail(doc.Components.Schemas, schema, map[string]bool{})
		findings = append(findings, resolveFindings...)
		for _, wire := range slices.Sorted(maps.Keys(fields)) {
			tag := fields[wire]
			switch tag {
			case "required":
				if !required[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema does not require %q, but api.%s tags it put:\"required\"", schema, wire, structName))
				}
				if nullable[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema marks %q nullable, but api.%s tags it put:\"required\"", schema, wire, structName))
				}
			case "nullable":
				if !required[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema does not require %q, but api.%s tags it put:\"nullable\"", schema, wire, structName))
				}
				if !nullable[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema does not mark %q nullable, but api.%s tags it put:\"nullable\"", schema, wire, structName))
				}
			case "optional", "conditional":
				if required[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema requires %q, but api.%s tags it put:%q", schema, wire, structName, tag))
				}
				if !nullable[wire] {
					findings = append(findings, fmt.Sprintf("the %s schema does not mark %q nullable, but api.%s tags it put:%q", schema, wire, structName, tag))
				}
			default:
				findings = append(findings, fmt.Sprintf("api.%s field %q has invalid put tag %q (want required, nullable, optional, or conditional)", structName, wire, tag))
			}
		}
		for _, prop := range slices.Sorted(maps.Keys(required)) {
			if _, ok := fields[prop]; !ok {
				findings = append(findings, fmt.Sprintf("the %s schema requires %q, which api.%s does not marshal", schema, prop, structName))
			}
		}
	}
	slices.Sort(findings)
	return findings, len(putSchemas)
}

func inPlaceResponseDescriptionFindings(ops []specOperation) ([]string, int) {
	var findings []string
	checked := 0
	for _, op := range ops {
		forEachMapping(yamlMapField(&op.node, "responses"), func(code string, resp *yaml.Node) {
			if yamlMapField(resp, "$ref") != nil {
				return
			}
			checked++
			if strings.TrimSpace(yamlString(yamlMapField(resp, "description"))) == "" {
				findings = append(findings, fmt.Sprintf("%s %s '%s' is written out in place with no description", strings.ToUpper(op.method), op.path, code))
			}
		})
	}
	slices.Sort(findings)
	return findings, checked
}

// assertOpenAPIFindings is the shared reporting half for the OpenAPI contract checks.
func assertOpenAPIFindings(r guard.Reporter, what string, reached, floor int, findings []string) {
	r.Helper()
	if reached == 0 {
		r.Fatalf("reached no %s; the check is no longer reading its inputs", what)
		return
	}
	if reached < floor {
		r.Fatalf("reached only %d %s, below floor %d", reached, what, floor)
		return
	}
	for _, f := range findings {
		r.Errorf("%s", f)
	}
}

func assertFinderCase(t *testing.T, findings []string, reached int, wantFind string) {
	t.Helper()
	assert.Positive(t, reached)
	if wantFind == "" {
		assert.Empty(t, findings)
		return
	}
	require.NotEmpty(t, findings)
	assert.Contains(t, strings.Join(findings, "\n"), wantFind)
}

type specFinderCase struct{ name, spec, wantFind string }

func runSpecFinderCases(t *testing.T, cases []specFinderCase, run func(*openAPIDocument) ([]string, int)) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			findings, reached := run(mustParseSpec(t, []byte(tc.spec)))
			assertFinderCase(t, findings, reached, tc.wantFind)
		})
	}
}

func TestOpenAPI_DescribesEveryAPIRoute(t *testing.T) {
	f, n := routeCoverageFindings(walkRoutes(newRoutingTestServer(t, newRoutingDatabase(t)).router), specOperations(specDocument(t)), documentedPublicRoutes)
	assertOpenAPIFindings(t, "API and public routes", n, openAPIRouteFloor, f)
}

func TestOpenAPI_NamesPathParametersAsTheRoutesDo(t *testing.T) {
	f, n := pathParameterNameFindings(walkRoutes(newRoutingTestServer(t, newRoutingDatabase(t)).router), specOperations(specDocument(t)))
	assertOpenAPIFindings(t, "joined routes", n, openAPIRouteFloor, f)
}

func TestOpenAPI_GivesEachOperationItsOwnID(t *testing.T) {
	f, n := operationIDFindings(specOperations(specDocument(t)))
	assertOpenAPIFindings(t, "OpenAPI operations", n, openAPIRouteFloor, f)
}

func TestOpenAPI_SchemaPropertiesMatchTheAPIStructs(t *testing.T) {
	f, n := schemaPropertyFindings(specDocument(t), structFields(t, filepath.Join(guard.SourceRoot(t), "core", "api")), schemaStructNames)
	assertOpenAPIFindings(t, "paired schemas", n, openAPISchemaFloor, f)
}

func TestOpenAPI_ResponseRequirednessMatchesOmitempty(t *testing.T) {
	f, n := responseRequiredFindings(specDocument(t), structFields(t, filepath.Join(guard.SourceRoot(t), "core", "api")), schemaStructNames)
	assertOpenAPIFindings(t, "response schemas", n, openAPIResponseSchemaFloor, f)
}

func TestOpenAPI_PutRequestRequirednessMatchesTags(t *testing.T) {
	f, n := putRequestRequiredFindings(specDocument(t), structPutTags(t, filepath.Join(guard.SourceRoot(t), "core", "api")), schemaStructNames)
	assertOpenAPIFindings(t, "PUT request schemas", n, openAPIPutRequestSchemaFloor, f)
}

func TestOpenAPI_InPlaceResponsesHaveDescriptions(t *testing.T) {
	f, n := inPlaceResponseDescriptionFindings(specOperations(specDocument(t)))
	assertOpenAPIFindings(t, "in-place responses", n, openAPIInPlaceResponseFloor, f)
}

func TestOpenAPI_GuardReporter(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, wantStop string
		reached, floor int
		findings       []string
	}{
		{"finding fails", "", 3, 2, []string{"broken item"}},
		{"no finding passes", "", 3, 2, nil},
		{"nothing reached stops", "reached no operations", 0, 1, nil},
		{"below floor stops", "below floor 2", 1, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := guard.Run(func(rep guard.Reporter) { assertOpenAPIFindings(rep, "operations", tc.reached, tc.floor, tc.findings) })
			assert.Equal(t, tc.wantStop != "", r.Stopped)
			assert.Contains(t, r.Fatal, tc.wantStop)
			assert.Equal(t, tc.findings, r.Errors)
		})
	}
}

func routerRoutes(entries ...string) []walkedRoute {
	r := routing.New()
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, entry := range entries {
		method, pattern, _ := strings.Cut(entry, " ")
		r.Method(method, pattern, noop)
	}
	return walkRoutes(r)
}

func TestOpenAPI_RouteCoverageFinder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, spec, wantFind string
		routes, public       []string
	}{
		{"matching api and public routes pass", "paths:\n  /api/v1/items/{id}: {parameters: [], get: {operationId: getItem}}\n  /public/logo: {get: {operationId: getLogo}}\n", "", []string{"GET /api/v1/items/{id}", "GET /public/logo", "HEAD /public/logo", "GET /login"}, []string{"/public/logo"}},
		{"documented trace operation not on router fails", "paths:\n  /api/v1/items: {get: {operationId: listItems}, trace: {operationId: traceItems}}\n", "TRACE /api/v1/items", []string{"GET /api/v1/items"}, nil},
		{"undocumented api route fails", "paths:\n  /api/v1/items: {get: {operationId: listItems}}\n", "POST /api/v1/items", []string{"GET /api/v1/items", "POST /api/v1/items"}, nil},
		{"stale documented public route fails", "paths:\n  /api/v1/items: {get: {operationId: listItems}}\n", "GET /public/missing", []string{"GET /api/v1/items"}, []string{"/public/missing"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, n := routeCoverageFindings(routerRoutes(tc.routes...), specOperations(mustParseSpec(t, []byte(tc.spec))), tc.public)
			assertFinderCase(t, f, n, tc.wantFind)
		})
	}
}

func TestOpenAPI_PathParameterNameFinder(t *testing.T) {
	t.Parallel()
	routes := routerRoutes("GET /api/v1/groups/{groupId}/members/{userId}")
	runSpecFinderCases(t, []specFinderCase{
		{"matching parameter names pass", "paths:\n  /api/v1/groups/{groupId}/members/{userId}: {get: {operationId: getMember}}\n", ""},
		{"swapped parameter names fail", "paths:\n  /api/v1/groups/{userId}/members/{groupId}: {get: {operationId: getMember}}\n", "/api/v1/groups/{userId}/members/{groupId}"},
	}, func(doc *openAPIDocument) ([]string, int) {
		return pathParameterNameFindings(routes, specOperations(doc))
	})
}

func TestOpenAPI_OperationIDFinder(t *testing.T) {
	t.Parallel()
	runSpecFinderCases(t, []specFinderCase{
		{"unique operationIds pass", "paths:\n  /api/v1/a: {get: {operationId: getA}}\n  /api/v1/b: {get: {operationId: getB}}\n", ""},
		{"missing operationId fails", "paths:\n  /api/v1/a: {get: {summary: no id}}\n", "GET /api/v1/a has no operationId"},
		{"null operationId fails", "paths:\n  /api/v1/a: {get: {operationId: null}}\n", "GET /api/v1/a has no operationId"},
		{"duplicated operationId fails", "paths:\n  /api/v1/a: {get: {operationId: dupID}}\n  /api/v1/b: {post: {operationId: dupID}}\n", "operationId dupID names 2 operations"},
	}, func(doc *openAPIDocument) ([]string, int) { return operationIDFindings(specOperations(doc)) })
}

func TestOpenAPI_SchemaPropertyFinder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := "package api\ntype Base struct { ID int64 `json:\"id\"` }\n" +
		"type WidgetResponse struct {\n\tBase\n\tName string `json:\"name,omitempty\"`\n\tHidden string `json:\"-\"`\n\tsecret string\n}\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "widget.go"), []byte(src), 0o600))
	structs := structFields(t, dir)
	for _, tc := range []struct {
		name, spec, wantFind string
		aliases              map[string]string
	}{
		{"matching properties with allOf and alias pass", "components:\n  schemas:\n    Base: {properties: {id: {type: integer}}}\n    Widget: {allOf: [{$ref: '#/components/schemas/Base'}, {properties: {name: {type: string}}}]}\n", "", map[string]string{"Widget": "WidgetResponse"}},
		{"missing Go field in schema fails", "components:\n  schemas:\n    Base: {properties: {id: {type: integer}}}\n    WidgetResponse: {properties: {id: {type: integer}}}\n", `api.WidgetResponse marshals "name"`, nil},
		{"extra property in schema fails", "components:\n  schemas:\n    Base: {properties: {id: {type: integer}}}\n    WidgetResponse: {properties: {id: {type: integer}, name: {type: string}, ghost: {type: string}}}\n", `WidgetResponse schema declares "ghost"`, nil},
		{"unpaired struct fails", "components:\n  schemas:\n    Base: {properties: {id: {type: integer}}}\n", "api.WidgetResponse", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, n := schemaPropertyFindings(mustParseSpec(t, []byte(tc.spec)), structs, tc.aliases)
			assertFinderCase(t, f, n, tc.wantFind)
		})
	}
}

func TestOpenAPI_ResponseRequiredFinder(t *testing.T) {
	t.Parallel()
	structs := map[string]map[string]bool{"ItemResponse": {"id": false, "note": true}, "ErrorResponse": {"error": false}, "CreateItemRequest": {"name": false}}
	const itemRef = "{content: {application/json: {schema: {$ref: '#/components/schemas/ItemResponse'}}}}"
	const reqRef = "{content: {application/json: {schema: {$ref: '#/components/schemas/CreateItemRequest'}}}}"
	const errRef = "{content: {application/json: {schema: {$ref: '#/components/schemas/ErrorResponse'}}}}"
	runSpecFinderCases(t, []specFinderCase{
		{"referenced shared response checked and unused shared response ignored",
			"paths:\n  /api/v1/items: {post: {operationId: createItem, requestBody: " + reqRef + ", responses: {'200': " + itemRef + ", '400': {$ref: '#/components/responses/UsedError'}}}}\n" +
				"components:\n  responses:\n    UsedError: " + errRef + "\n    UnusedResponse: " + reqRef + "\n" +
				"  schemas:\n    ItemResponse: {required: [id], properties: {id: {type: integer}, note: {type: string}}}\n" +
				"    ErrorResponse: {required: [error], properties: {error: {type: string}}}\n    CreateItemRequest: {properties: {name: {type: string}}}\n", ""},
		{"non-omitempty field missing from required fails", "paths:\n  /api/v1/items: {get: {operationId: getItem, responses: {'200': " + itemRef + "}}}\ncomponents:\n  schemas:\n    ItemResponse: {properties: {id: {type: integer}, note: {type: string}}}\n", `ItemResponse schema does not require "id"`},
		{"omitempty field listed as required fails", "paths:\n  /api/v1/items: {get: {operationId: getItem, responses: {'200': " + itemRef + "}}}\ncomponents:\n  schemas:\n    ItemResponse: {required: [id, note], properties: {id: {type: integer}, note: {type: string}}}\n", `ItemResponse schema requires "note"`},
		{"schema reached from both request and response fails", "paths:\n  /api/v1/items: {post: {operationId: createItem, requestBody: " + itemRef + ", responses: {'200': " + itemRef + "}}}\ncomponents:\n  schemas:\n    ItemResponse: {required: [id], properties: {id: {type: integer}}}\n", "schema ItemResponse is reached from both a response and a request body"},
		{"referenced shared response missing required field fails", "paths:\n  /api/v1/items: {get: {operationId: getItem, responses: {'400': {$ref: '#/components/responses/UsedError'}}}}\ncomponents:\n  responses:\n    UsedError: " + errRef + "\n  schemas:\n    ErrorResponse: {properties: {error: {type: string}}}\n", `ErrorResponse schema does not require "error"`},
	}, func(doc *openAPIDocument) ([]string, int) { return responseRequiredFindings(doc, structs, nil) })
}

func TestOpenAPI_PutRequestRequiredFinder(t *testing.T) {
	t.Parallel()
	const reqRef = "{content: {application/json: {schema: {$ref: '#/components/schemas/UpdateItemRequest'}}}}"
	putTags := map[string]map[string]string{
		"UpdateItemRequest": {
			"name":         "required",
			"slot":         "nullable",
			"keepExisting": "optional",
			"condField":    "conditional",
		},
	}
	runSpecFinderCases(t, []specFinderCase{
		{"matching required, nullable, optional-nullable and conditional-nullable pass",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true, enum: [a, b, null]}\n", ""},
		{"required field omitted from required fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema does not require "name"`},
		{"required field marked nullable fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string, nullable: true}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema marks "name" nullable`},
		{"nullable field missing nullable true fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema does not mark "slot" nullable`},
		{"nullable allOf without type or with non-nullable ref fails under OAS 3.0.3",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    SlotObj:\n      type: object\n      properties: {id: {type: integer}}\n" +
				"    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {nullable: true, allOf: [{$ref: '#/components/schemas/SlotObj'}]}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema does not mark "slot" nullable`},
		{"nullable allOf with type object and nullable ref passes",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    SlotObj:\n      type: object\n      nullable: true\n      properties: {id: {type: integer}}\n" +
				"    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: object, nullable: true, allOf: [{$ref: '#/components/schemas/SlotObj'}]}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			""},
		{"optional field without nullable true fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema does not mark "keepExisting" nullable`},
		{"nullable enum omitting null fails under OAS 3.0.3",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true, enum: [a, b]}\n",
			`UpdateItemRequest schema does not mark "condField" nullable`},
		{"optional field listed as required fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot, keepExisting]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema requires "keepExisting"`},
		{"conditional field listed as required fails",
			"paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
				"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name, slot, condField]\n" +
				"      properties:\n        name: {type: string}\n        slot: {type: integer, nullable: true}\n" +
				"        keepExisting: {type: boolean, nullable: true}\n        condField: {type: string, nullable: true}\n",
			`UpdateItemRequest schema requires "condField"`},
	}, func(doc *openAPIDocument) ([]string, int) { return putRequestRequiredFindings(doc, putTags, nil) })

	t.Run("missing or invalid put tag fails", func(t *testing.T) {
		t.Parallel()
		spec := "paths:\n  /api/v1/items/{id}: {put: {operationId: updateItem, requestBody: " + reqRef + "}}\n" +
			"components:\n  schemas:\n    UpdateItemRequest:\n      required: [name]\n      properties:\n        name: {type: string}\n"
		f, n := putRequestRequiredFindings(mustParseSpec(t, []byte(spec)), map[string]map[string]string{
			"UpdateItemRequest": {"name": ""},
		}, nil)
		assertFinderCase(t, f, n, `api.UpdateItemRequest field "name" has invalid put tag ""`)
	})
}

func TestOpenAPI_InPlaceResponseDescriptionFinder(t *testing.T) {
	t.Parallel()
	runSpecFinderCases(t, []specFinderCase{
		{"described in-place response and ref response pass", "paths:\n  /api/v1/items: {get: {operationId: listItems, responses: {'200': {description: list}, '401': {$ref: '#/components/responses/Unauthorized'}}}}\n", ""},
		{"in-place response without description fails", "paths:\n  /api/v1/items: {get: {operationId: listItems, responses: {'200': {content: {}}}}}\n", "GET /api/v1/items '200' is written out in place with no description"},
		{"in-place response with null description fails", "paths:\n  /api/v1/items: {get: {operationId: listItems, responses: {'200': {description: null}}}}\n", "GET /api/v1/items '200' is written out in place with no description"},
	}, func(doc *openAPIDocument) ([]string, int) {
		return inPlaceResponseDescriptionFindings(specOperations(doc))
	})
}
