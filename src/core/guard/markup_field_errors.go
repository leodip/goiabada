package guard

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// FieldErrorRules enables the console's three field-error rules (#845 decisions 8, 11, 12 and 15)
// on AssertWellFormedTemplates. Pass nil when the server's forms stay on a top notice, as the auth
// server's cards do.
type FieldErrorRules struct {
	// Pending names the page templates, as paths under root, not yet converted to the pattern.
	// Each entry must name an existing template that still breaks a field-error rule, so the list
	// only shrinks as forms convert.
	Pending []string
}

// fieldErrorWalk collects the elements and references a page reading needs to hold the console's
// three field-error rules:
//
//  1. No control or group is described by a refusal's notice (notice-danger); a caution about
//     stored data (notice-caution) may describe one.
//  2. Nothing is marked aria-invalid="true" without a visible field-error (or, for a stored-data
//     warning, a notice-caution) describing it in the same branch, accepting an enclosing group's
//     description for its invalid radio or checkbox options; and every visible field-error is named
//     by some control or group's aria-describedby in the same branch, which checks an upload slot's
//     group with nothing marked invalid.
//  3. No field-hint sitting under a control (or under a group's controls) comes before its
//     field-error; help above a control and instructions shared by several fields are allowed.
type fieldErrorWalk struct {
	noticeDangers  []markupID
	noticeCautions []markupID
	fieldErrors    []fieldErrorEl
	fieldHints     []fieldHintEl
	controls       []fieldControlEl
	groups         []fieldGroupEl
	fieldCount     int
}

type fieldErrorEl struct {
	seq          int
	id           string
	path         markupPath
	where        markupWhere
	alwaysHidden bool
	anyHidden    bool
	fieldIdx     int
}

type fieldHintEl struct {
	seq      int
	id       string
	path     markupPath
	where    markupWhere
	fieldIdx int
}

type controlSeq struct {
	seq  int
	path markupPath
}

type fieldControlEl struct {
	seq             int
	tag             string
	where           markupWhere
	path            markupPath
	isOption        bool
	isInteractive   bool
	describedBy     []markupFact
	invalid         []markupPath
	enclosingGroups []int
	fieldIdx        int
}

type fieldGroupEl struct {
	seq         int
	endSeq      int
	tag         string
	where       markupWhere
	path        markupPath
	describedBy []markupFact
	invalid     []markupPath
	controlSeqs []controlSeq
}

func (s *markupState) isInertHidden() bool {
	return len(s.stack) > 0 && s.stack[len(s.stack)-1].inertHidden
}

func enclosingFieldIdx(s *markupState) int {
	for i := len(s.stack) - 1; i >= 0; i-- {
		if s.stack[i].fieldIdx >= 0 {
			return s.stack[i].fieldIdx
		}
	}
	return -1
}

func enclosingGroupIndices(s *markupState) []int {
	var out []int
	for i := range s.stack {
		if s.stack[i].groupIdx >= 0 {
			out = append(out, s.stack[i].groupIdx)
		}
	}
	return out
}

func (w *markupWalk) recordFieldErrorElement(s *markupState, t *markupTag, el *openElement) {
	if w.fe == nil {
		return
	}
	if t.has("inert") && t.every("aria-hidden", func(v string) bool { return strings.TrimSpace(v) == "true" }) {
		el.inertHidden = true
	}
	if el.inertHidden {
		return
	}
	w.seq++
	seq := w.seq
	path := append(markupPath{}, s.path...)
	fieldIdx := enclosingFieldIdx(s)
	enclosingGroups := enclosingGroupIndices(s)

	if len(tagClassPaths(t, "field")) > 0 {
		el.fieldIdx = w.fe.fieldCount
		w.fe.fieldCount++
	}

	ids := tagIDAlts(t)
	for _, cp := range tagClassPaths(t, "notice-danger") {
		for _, id := range ids {
			if !cp.excludes(id.path) {
				w.fe.noticeDangers = append(w.fe.noticeDangers, markupID{
					markupFact: markupFact{value: id.text, path: mergePaths(cp, id.path), where: t.where},
					dynamic:    id.dynamic(),
				})
			}
		}
	}
	if !t.has("hidden") {
		for _, cp := range tagClassPaths(t, "notice-caution") {
			for _, id := range ids {
				if !cp.excludes(id.path) {
					w.fe.noticeCautions = append(w.fe.noticeCautions, markupID{
						markupFact: markupFact{value: id.text, path: mergePaths(cp, id.path), where: t.where},
						dynamic:    id.dynamic(),
					})
				}
			}
		}
	}
	for _, cp := range tagClassPaths(t, "field-error") {
		if len(ids) == 0 {
			w.fe.fieldErrors = append(w.fe.fieldErrors, fieldErrorEl{
				seq: seq, path: cp, where: t.where, alwaysHidden: t.has("hidden"), anyHidden: t.written("hidden"), fieldIdx: fieldIdx,
			})
			continue
		}
		for _, id := range ids {
			if !cp.excludes(id.path) {
				w.fe.fieldErrors = append(w.fe.fieldErrors, fieldErrorEl{
					seq: seq, id: id.text, path: mergePaths(cp, id.path),
					where: t.where, alwaysHidden: t.has("hidden"), anyHidden: t.written("hidden"), fieldIdx: fieldIdx,
				})
			}
		}
	}
	for _, cp := range tagClassPaths(t, "field-hint") {
		if len(ids) == 0 {
			w.fe.fieldHints = append(w.fe.fieldHints, fieldHintEl{
				seq: seq, path: cp, where: t.where, fieldIdx: fieldIdx,
			})
			continue
		}
		for _, id := range ids {
			if !cp.excludes(id.path) {
				w.fe.fieldHints = append(w.fe.fieldHints, fieldHintEl{
					seq: seq, id: id.text, path: mergePaths(cp, id.path),
					where: t.where, fieldIdx: fieldIdx,
				})
			}
		}
	}

	isGroup := isGroupElement(t)
	if isGroup {
		g := fieldGroupEl{
			seq:         seq,
			endSeq:      math.MaxInt,
			tag:         t.name,
			where:       t.where,
			path:        path,
			describedBy: tagDescribedBy(t),
			invalid:     tagInvalidTrue(t),
		}
		el.groupIdx = len(w.fe.groups)
		w.fe.groups = append(w.fe.groups, g)
	}

	interactive := isInteractiveControl(t)
	if interactive {
		for _, gi := range enclosingGroups {
			w.fe.groups[gi].controlSeqs = append(w.fe.groups[gi].controlSeqs, controlSeq{seq: seq, path: path})
		}
		w.fe.controls = append(w.fe.controls, fieldControlEl{
			seq:             seq,
			tag:             t.name,
			where:           t.where,
			path:            path,
			isOption:        isOptionControl(t),
			isInteractive:   true,
			describedBy:     tagDescribedBy(t),
			invalid:         tagInvalidTrue(t),
			enclosingGroups: enclosingGroups,
			fieldIdx:        fieldIdx,
		})
	} else if !isGroup {
		if invalid := tagInvalidTrue(t); len(invalid) > 0 {
			w.fe.controls = append(w.fe.controls, fieldControlEl{
				seq:             seq,
				tag:             t.name,
				where:           t.where,
				path:            path,
				describedBy:     tagDescribedBy(t),
				invalid:         invalid,
				enclosingGroups: enclosingGroups,
				fieldIdx:        fieldIdx,
			})
		}
	}
}

func (w *markupWalk) closeFieldErrorElement(el *openElement) {
	if w.fe != nil && el.groupIdx >= 0 {
		w.fe.groups[el.groupIdx].endSeq = w.seq
	}
}

func (w *markupWalk) checkFieldErrors() {
	if w.fe == nil {
		return
	}
	var findings []markupFinding
	report := func(where markupWhere, format string, args ...any) {
		context := ""
		if where.via != "" {
			context += " (where " + where.via + " calls it)"
		}
		context += pageSuffix(w.page)
		findings = append(findings, markupFinding{file: where.file, line: where.line, message: fmt.Sprintf(format, args...), context: context})
	}

	fe := w.fe

	// Rule (a): no control or group described by a refusal's notice (notice-danger).
	checkNoticeRef := func(tag string, where markupWhere, refs []markupFact) {
		for _, ref := range refs {
			for _, nd := range fe.noticeDangers {
				if nd.value == ref.value && !nd.path.excludes(ref.path) {
					report(where, "<%s> is described by refusal notice %q: draw a field-error under the field instead", tag, ref.value)
					break
				}
			}
		}
	}
	for _, c := range fe.controls {
		if c.isInteractive {
			checkNoticeRef(c.tag, c.where, c.describedBy)
		}
	}
	for _, g := range fe.groups {
		checkNoticeRef(g.tag, g.where, g.describedBy)
	}

	// Rule (b): nothing marked aria-invalid="true" without a visible field-error (or stored-data
	// notice-caution) describing it in the same branch; and every visible field-error is named by
	// some control or group's aria-describedby in the same branch.
	describedInvalidPaths := func(refs []markupFact) []markupPath {
		var paths []markupPath
		for _, ref := range refs {
			for _, errEl := range fe.fieldErrors {
				if !errEl.alwaysHidden && errEl.id != "" && errEl.id == ref.value && !errEl.path.excludes(ref.path) {
					paths = append(paths, mergePaths(ref.path, errEl.path))
				}
			}
			for _, nc := range fe.noticeCautions {
				if nc.value == ref.value && !nc.path.excludes(ref.path) {
					paths = append(paths, mergePaths(ref.path, nc.path))
				}
			}
		}
		return paths
	}
	for _, c := range fe.controls {
		if len(c.invalid) == 0 {
			continue
		}
		refs := append([]markupFact{}, c.describedBy...)
		if c.isOption {
			for _, gi := range c.enclosingGroups {
				refs = append(refs, fe.groups[gi].describedBy...)
			}
		}
		valid := describedInvalidPaths(refs)
		for _, invPath := range c.invalid {
			if !covers(valid, invPath) {
				report(c.where, `<%s> is marked aria-invalid="true" without a field-error describing it in the same branch`, c.tag)
				break
			}
		}
	}
	for _, g := range fe.groups {
		if len(g.invalid) == 0 {
			continue
		}
		valid := describedInvalidPaths(g.describedBy)
		for _, invPath := range g.invalid {
			if !covers(valid, invPath) {
				report(g.where, `<%s> is marked aria-invalid="true" without a field-error describing it in the same branch`, g.tag)
				break
			}
		}
	}
	for _, errEl := range fe.fieldErrors {
		if errEl.anyHidden {
			continue
		}
		if errEl.id == "" {
			report(errEl.where, "field-error has no id for a control or group's aria-describedby to name")
			continue
		}
		var refPaths []markupPath
		for _, c := range fe.controls {
			for _, ref := range c.describedBy {
				if ref.value == errEl.id {
					refPaths = append(refPaths, ref.path)
				}
			}
		}
		for _, g := range fe.groups {
			for _, ref := range g.describedBy {
				if ref.value == errEl.id {
					refPaths = append(refPaths, ref.path)
				}
			}
		}
		if !covers(refPaths, errEl.path) {
			report(errEl.where, "field-error %q is not named by any control or group's aria-describedby in the same branch", errEl.id)
		}
	}

	// Rule (c): no field-hint under a control (or under a group's controls) before its field-error.
	reportedHintSeq := map[int]bool{}
	for _, c := range fe.controls {
		if !c.isInteractive {
			continue
		}
		for _, refM := range c.describedBy {
			for _, errEl := range matchErrorsForControl(fe.fieldErrors, refM.value, c.fieldIdx) {
				if !pathsCompatible(c.path, refM.path, errEl.path) {
					continue
				}
				for _, refH := range c.describedBy {
					for _, hint := range matchHintsForControl(fe.fieldHints, refH.value, c.fieldIdx) {
						if !pathsCompatible(c.path, refM.path, errEl.path, refH.path, hint.path) {
							continue
						}
						if c.seq < hint.seq && hint.seq < errEl.seq {
							reportedHintSeq[hint.seq] = true
							report(hint.where, "field-hint %q sits under <%s> before field-error %q: put the message directly under the control, before the help", hint.id, c.tag, errEl.id)
						}
					}
				}
			}
		}
	}
	for _, g := range fe.groups {
		for _, refM := range g.describedBy {
			for _, errEl := range matchErrorsForGroup(fe.fieldErrors, refM.value, g.seq, g.endSeq) {
				if !pathsCompatible(g.path, refM.path, errEl.path) {
					continue
				}
				anchor := g.seq
				for _, ctrl := range g.controlSeqs {
					if ctrl.seq < errEl.seq && !ctrl.path.excludes(errEl.path) && ctrl.seq > anchor {
						anchor = ctrl.seq
					}
				}
				for _, refH := range g.describedBy {
					for _, hint := range matchHintsForGroup(fe.fieldHints, refH.value, g.seq, g.endSeq) {
						if !pathsCompatible(g.path, refM.path, errEl.path, refH.path, hint.path) {
							continue
						}
						if anchor < hint.seq && hint.seq < errEl.seq {
							reportedHintSeq[hint.seq] = true
							report(hint.where, "field-hint %q sits under <%s>'s controls before field-error %q: put the message directly under the controls, before the help", hint.id, g.tag, errEl.id)
						}
					}
				}
			}
		}
	}
	for _, hint := range fe.fieldHints {
		if hint.fieldIdx < 0 || reportedHintSeq[hint.seq] {
			continue
		}
		for _, errEl := range fe.fieldErrors {
			if errEl.fieldIdx != hint.fieldIdx || hint.seq >= errEl.seq || hint.path.excludes(errEl.path) {
				continue
			}
			for _, c := range fe.controls {
				if c.isInteractive && c.fieldIdx == hint.fieldIdx && c.seq < hint.seq && pathsCompatible(c.path, hint.path, errEl.path) {
					reportedHintSeq[hint.seq] = true
					report(hint.where, "field-hint sits under <%s> before field-error: put the message directly under the control, before the help", c.tag)
					break
				}
			}
			if reportedHintSeq[hint.seq] {
				break
			}
		}
	}

	if w.kind == pageReading && w.set.pending[w.set.rel(w.pageFile)] {
		if len(findings) > 0 {
			w.set.pendingBroken[w.set.rel(w.pageFile)] = true
		}
		return
	}
	w.found = append(w.found, findings...)
}

func matchErrorsForControl(all []fieldErrorEl, id string, fieldIdx int) []fieldErrorEl {
	if strings.Contains(id, "{{") && fieldIdx >= 0 {
		var scoped []fieldErrorEl
		for _, e := range all {
			if e.id == id && e.fieldIdx == fieldIdx {
				scoped = append(scoped, e)
			}
		}
		if len(scoped) > 0 {
			return scoped
		}
	}
	var out []fieldErrorEl
	for _, e := range all {
		if e.id == id {
			out = append(out, e)
		}
	}
	return out
}

func matchHintsForControl(all []fieldHintEl, id string, fieldIdx int) []fieldHintEl {
	if strings.Contains(id, "{{") && fieldIdx >= 0 {
		var scoped []fieldHintEl
		for _, h := range all {
			if h.id == id && h.fieldIdx == fieldIdx {
				scoped = append(scoped, h)
			}
		}
		if len(scoped) > 0 {
			return scoped
		}
	}
	var out []fieldHintEl
	for _, h := range all {
		if h.id == id {
			out = append(out, h)
		}
	}
	return out
}

func matchErrorsForGroup(all []fieldErrorEl, id string, startSeq, endSeq int) []fieldErrorEl {
	if strings.Contains(id, "{{") {
		var scoped []fieldErrorEl
		for _, e := range all {
			if e.id == id && startSeq <= e.seq && e.seq <= endSeq {
				scoped = append(scoped, e)
			}
		}
		if len(scoped) > 0 {
			return scoped
		}
	}
	var out []fieldErrorEl
	for _, e := range all {
		if e.id == id {
			out = append(out, e)
		}
	}
	return out
}

func matchHintsForGroup(all []fieldHintEl, id string, startSeq, endSeq int) []fieldHintEl {
	if strings.Contains(id, "{{") {
		var scoped []fieldHintEl
		for _, h := range all {
			if h.id == id && startSeq <= h.seq && h.seq <= endSeq {
				scoped = append(scoped, h)
			}
		}
		if len(scoped) > 0 {
			return scoped
		}
	}
	var out []fieldHintEl
	for _, h := range all {
		if h.id == id {
			out = append(out, h)
		}
	}
	return out
}

func tagClassPaths(t *markupTag, class string) []markupPath {
	var out []markupPath
	for _, a := range t.attrs {
		if a.name != "class" {
			continue
		}
		for _, v := range a.alts {
			if slices.Contains(strings.Fields(v.text), class) {
				out = append(out, v.path)
			}
		}
	}
	return out
}

func tagIDAlts(t *markupTag) []markupText {
	var out []markupText
	for _, a := range t.attrs {
		if a.name == "id" {
			out = append(out, a.alts...)
		}
	}
	return out
}

func tagDescribedBy(t *markupTag) []markupFact {
	var out []markupFact
	for _, a := range t.attrs {
		if a.name != "aria-describedby" {
			continue
		}
		for _, v := range a.alts {
			for _, id := range strings.Fields(v.text) {
				out = append(out, markupFact{value: id, path: v.path, where: t.where})
			}
		}
	}
	return out
}

func tagInvalidTrue(t *markupTag) []markupPath {
	var out []markupPath
	for _, a := range t.attrs {
		if a.name != "aria-invalid" {
			continue
		}
		for _, v := range a.alts {
			if strings.EqualFold(strings.TrimSpace(v.text), "true") {
				out = append(out, v.path)
			}
		}
	}
	return out
}

func isGroupElement(t *markupTag) bool {
	if t.name == "fieldset" {
		return true
	}
	for _, v := range t.texts("role") {
		for _, role := range strings.Fields(strings.ToLower(v)) {
			if role == "group" || role == "radiogroup" {
				return true
			}
		}
	}
	return false
}

func isInteractiveControl(t *markupTag) bool {
	switch t.name {
	case "select", "textarea", "button":
		return true
	case "input":
		return !t.every("type", func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "hidden") })
	}
	return false
}

func isOptionControl(t *markupTag) bool {
	if t.name != "input" {
		return false
	}
	for _, v := range t.texts("type") {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "radio", "checkbox":
			return true
		}
	}
	return false
}

func mergePaths(a, b markupPath) markupPath {
	out := append(markupPath{}, a...)
	for _, step := range b {
		if !out.takes(step) {
			out = append(out, step)
		}
	}
	return out
}

func pathsCompatible(ps ...markupPath) bool {
	for i := range ps {
		for j := i + 1; j < len(ps); j++ {
			if ps[i].excludes(ps[j]) {
				return false
			}
		}
	}
	return true
}
