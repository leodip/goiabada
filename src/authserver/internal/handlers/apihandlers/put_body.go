package apihandlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"

	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

type putFieldRequirement uint8

const (
	putFieldRequired putFieldRequirement = iota + 1
	putFieldNullable
	putFieldOptional
	putFieldConditional
)

type putFieldKind uint8

const (
	putKindOther putFieldKind = iota
	putKindBool
	putKindInt
	putKindString
	putKindSlice
	putKindObject
)

type putFieldSpec struct {
	jsonName    string
	requirement putFieldRequirement
	kind        putFieldKind
}

type putFieldRefusal func(w http.ResponseWriter, r *http.Request)

type putDecodeOptions struct {
	schemaType      reflect.Type
	maxBytes        int64
	refusePassword  bool
	refuseSecretKey bool
	missingRefusals map[string]putFieldRefusal
	skipFields      map[string]bool
}

var putStructSpecCache sync.Map // map[reflect.Type][]putFieldSpec

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func loadPutStructSpec(t reflect.Type) ([]putFieldSpec, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if cached, ok := putStructSpecCache.Load(t); ok {
		return cached.([]putFieldSpec), nil
	}
	if t.Kind() != reflect.Struct {
		return nil, errs.Errorf("PUT request target %s is not a struct", t)
	}
	specs, err := buildPutStructSpec(t)
	if err != nil {
		return nil, err
	}
	putStructSpecCache.Store(t, specs)
	return specs, nil
}

func buildPutStructSpec(t reflect.Type) ([]putFieldSpec, error) {
	specs := make([]putFieldSpec, 0, t.NumField())
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		if f.Anonymous {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				embedded, err := buildPutStructSpec(ft)
				if err != nil {
					return nil, err
				}
				specs = append(specs, embedded...)
				continue
			}
		}
		jsonName, ok := jsonWireName(f)
		if !ok {
			continue
		}
		req, err := parsePutRequirement(f.Tag.Get("put"), t.Name(), f.Name)
		if err != nil {
			return nil, err
		}
		specs = append(specs, putFieldSpec{
			jsonName:    jsonName,
			requirement: req,
			kind:        classifyPutFieldKind(f.Type),
		})
	}
	return specs, nil
}

func jsonWireName(f reflect.StructField) (string, bool) {
	raw, ok := f.Tag.Lookup("json")
	if !ok {
		return f.Name, true
	}
	name, _, hasOpts := strings.Cut(raw, ",")
	if name == "-" && !hasOpts {
		return "", false
	}
	if name == "" {
		return f.Name, true
	}
	return name, true
}

func parsePutRequirement(tag, structName, fieldName string) (putFieldRequirement, error) {
	switch tag {
	case "required":
		return putFieldRequired, nil
	case "nullable":
		return putFieldNullable, nil
	case "optional":
		return putFieldOptional, nil
	case "conditional":
		return putFieldConditional, nil
	default:
		return 0, errs.Errorf("PUT request field %s.%s has invalid put tag %q", structName, fieldName, tag)
	}
}

func classifyPutFieldKind(t reflect.Type) putFieldKind {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Bool:
		return putKindBool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return putKindInt
	case reflect.String:
		return putKindString
	case reflect.Slice:
		return putKindSlice
	case reflect.Struct, reflect.Map:
		return putKindObject
	default:
		return putKindOther
	}
}

// decodePutBody reads r.Body once as a strict JSON object, runs optional Tier-2b account checks,
// unmarshals into dst, and refuses missing or null required fields according to the PUT request
// struct's `put` tags (#1318).
func decodePutBody(w http.ResponseWriter, r *http.Request, dst any, opts ...putDecodeOptions) (*strictJSONObject, bool) {
	var cfg putDecodeOptions
	if len(opts) > 0 {
		cfg = opts[0]
	}

	if r.Body == nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return nil, false
	}

	var reader io.Reader = r.Body
	if cfg.maxBytes > 0 {
		reader = http.MaxBytesReader(w, r.Body, cfg.maxBytes)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return nil, false
	}

	obj, err := parseStrictJSONObject(body)
	if err != nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return nil, false
	}

	if !checkAccountRefusedKeys(w, r, obj, cfg.refuseSecretKey, cfg.refusePassword) {
		return nil, false
	}

	if err = json.Unmarshal(body, dst); err != nil {
		writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
		return nil, false
	}

	schemaType := cfg.schemaType
	if schemaType == nil {
		schemaType = reflect.TypeOf(dst)
	}
	specs, err := loadPutStructSpec(schemaType)
	if err != nil {
		writeInternalServerError(w, r, err)
		return nil, false
	}

	// Pass 1: validate key uniqueness and exact case for every recognized field (required, nullable,
	// optional, and conditional) so duplicate or differently cased optional switches (such as
	// remove / clearSmtpPassword / clearTurnstileSecretKey / keepBackchannelLogoutUri) can never
	// slip through Go's case-insensitive json.Unmarshal (#1318).
	type lookedUpField struct {
		raw     json.RawMessage
		present bool
	}
	lookedUp := make([]lookedUpField, len(specs))
	for i, spec := range specs {
		if cfg.skipFields[spec.jsonName] {
			continue
		}
		raw, present, fieldErr := obj.lookupKey(spec.jsonName, spec.jsonName, jsonPointer(spec.jsonName))
		if fieldErr != nil {
			writeExpectedFieldError(w, fieldErr)
			return nil, false
		}
		lookedUp[i] = lookedUpField{raw: raw, present: present}
	}

	// Pass 2: enforce presence and non-null rules on required and nullable fields.
	for i, spec := range specs {
		if cfg.skipFields[spec.jsonName] {
			continue
		}
		if spec.requirement != putFieldRequired && spec.requirement != putFieldNullable {
			continue
		}
		entry := lookedUp[i]
		missing := !entry.present || (spec.requirement == putFieldRequired && isJSONNull(entry.raw))
		if !missing {
			continue
		}
		if refusal, ok := cfg.missingRefusals[spec.jsonName]; ok && refusal != nil {
			refusal(w, r)
			return nil, false
		}
		writeMissingPutFieldError(w, spec)
		return nil, false
	}

	return obj, true
}

// requirePutField checks a conditionally required field on an already-decoded PUT object, refusing
// absence, null, duplicate keys, or wrong-cased keys with 400 and error_field.
func requirePutField(
	w http.ResponseWriter,
	r *http.Request,
	obj *strictJSONObject,
	fieldName string,
	kind putFieldKind,
	override putFieldRefusal,
) bool {
	raw, present, fieldErr := obj.lookupKey(fieldName, fieldName, jsonPointer(fieldName))
	if fieldErr != nil {
		writeExpectedFieldError(w, fieldErr)
		return false
	}
	if !present || isJSONNull(raw) {
		if override != nil {
			override(w, r)
			return false
		}
		writeMissingPutFieldError(w, putFieldSpec{
			jsonName:    fieldName,
			requirement: putFieldRequired,
			kind:        kind,
		})
		return false
	}
	return true
}

func checkAccountRefusedKeys(w http.ResponseWriter, r *http.Request, obj *strictJSONObject, checkSecretKey, checkPassword bool) bool {
	if checkSecretKey {
		for _, f := range obj.fields {
			if f.key == "secretKey" {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPSecretKeyNotAccepted, nil), "SECRET_KEY_NOT_ACCEPTED", http.StatusBadRequest)
				return false
			}
		}
	}
	if checkPassword {
		for _, f := range obj.fields {
			if strings.EqualFold(f.key, "password") || strings.EqualFold(f.key, "currentPassword") {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountPasswordFieldNotAccepted, nil), "PASSWORD_FIELD_NOT_ACCEPTED", http.StatusBadRequest)
				return false
			}
		}
	}
	return true
}

func writeMissingPutFieldError(w http.ResponseWriter, spec putFieldSpec) {
	var msg string
	if spec.requirement == putFieldNullable {
		switch spec.kind {
		case putKindBool:
			msg = fmt.Sprintf("%s is required: send true, false, or null.", spec.jsonName)
		case putKindObject:
			msg = fmt.Sprintf("%s is required: send an object or null.", spec.jsonName)
		default:
			msg = fmt.Sprintf("%s is required: send a value or null.", spec.jsonName)
		}
	} else {
		switch spec.kind {
		case putKindBool:
			msg = fmt.Sprintf("%s is required: send true or false.", spec.jsonName)
		case putKindInt:
			msg = fmt.Sprintf("%s is required: send an integer.", spec.jsonName)
		case putKindString:
			msg = fmt.Sprintf("%s is required: send a string (or \"\" for none).", spec.jsonName)
		case putKindSlice:
			msg = fmt.Sprintf("%s is required: send a list (or [] for none).", spec.jsonName)
		case putKindObject:
			msg = fmt.Sprintf("%s is required: send a JSON object.", spec.jsonName)
		default:
			msg = fmt.Sprintf("%s is required.", spec.jsonName)
		}
	}
	apiresponse.WriteErrorAt(w, msg, "VALIDATION_ERROR", jsonPointer(spec.jsonName), http.StatusBadRequest)
}

func localizedRequiredField(code, field string) putFieldRefusal {
	return func(w http.ResponseWriter, r *http.Request) {
		writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(code, nil), field))
	}
}

func codedRequiredField(localizedCode, wireCode, field string) putFieldRefusal {
	return func(w http.ResponseWriter, r *http.Request) {
		apiresponse.WriteErrorAt(w, i18n.NewLocalizedError(localizedCode, nil).Localize(r.Context()), wireCode, jsonPointer(field), http.StatusBadRequest)
	}
}

func validationRequiredField(field, message string) putFieldRefusal {
	return func(w http.ResponseWriter, _ *http.Request) {
		apiresponse.WriteErrorAt(w, message, "VALIDATION_ERROR", jsonPointer(field), http.StatusBadRequest)
	}
}

func decodeAccountPutBody(
	w http.ResponseWriter,
	r *http.Request,
	dst any,
	checkSecretKey bool,
	missingRefusals map[string]putFieldRefusal,
) (*strictJSONObject, bool) {
	return decodePutBody(w, r, dst, putDecodeOptions{
		maxBytes:        maxAccountMutationBodyBytes,
		refusePassword:  true,
		refuseSecretKey: checkSecretKey,
		missingRefusals: missingRefusals,
	})
}
