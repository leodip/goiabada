// Command check-unit-record checks the #1053 unit-test audit record
// (unit-tests.csv and unit-test-files.csv) against the Go AST declarations of
// the four unit tiers at the start commit and in the working tree.
package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var unitRoots = []string{
	"src/core",
	"src/authserver/cmd",
	"src/authserver/internal",
	"src/authserver/web",
	"src/adminconsole",
	"src/cmd/goiabada-setup",
}

var wantTestsHeader = []string{
	"start_package", "start_file", "start_test",
	"assigned_to", "verdict",
	"end_package", "end_file", "end_test",
	"holds", "reason", "proof",
}

var wantFilesHeader = []string{
	"file", "tier", "package", "assigned_to", "status",
	"lines", "declared_tests", "guard_tests",
	"git_commits", "git_with_product", "git_test_only",
	"git_first", "git_last", "git_issues",
	"ci_failure_runs", "ci_product_bug_runs", "ci_failed_tests",
	"ci_plain_sec", "ci_race_sec", "local_plain_sec", "local_race_sec",
	"slowest_race_test", "clock_candidates", "mock_on_calls",
}

type testID struct {
	pkg  string
	file string
	name string
}

func (id testID) String() string {
	return id.file + "::" + id.name + " (" + id.pkg + ")"
}

type treeSnapshot struct {
	files map[string]bool
	tests map[testID]bool
}

func isTopLevelTest(fn *ast.FuncDecl) bool {
	if fn.Recv != nil {
		return false
	}
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Test") || name == "TestMain" {
		return false
	}
	if len(name) > 4 {
		r, _ := utf8.DecodeRuneInString(name[4:])
		if unicode.IsLower(r) {
			return false
		}
	}
	return fn.Type.Params != nil && len(fn.Type.Params.List) == 1
}

func isExcludedTestdata(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if seg == "testdata" {
			return true
		}
	}
	return false
}

func parseTestsFromBytes(fset *token.FileSet, rel string, src []byte) ([]testID, error) {
	f, err := parser.ParseFile(fset, rel, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", rel, err)
	}
	pkg := path.Dir(rel)
	var out []testID
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && isTopLevelTest(fn) {
			out = append(out, testID{pkg: pkg, file: rel, name: fn.Name.Name})
		}
	}
	return out, nil
}

func snapshotAtCommit(repo, commit string) (*treeSnapshot, error) {
	args := append([]string{"-C", repo, "ls-tree", "-r", "--name-only", commit, "--"}, unitRoots...)
	cmdList := exec.Command("git", args...)
	var listErr bytes.Buffer
	cmdList.Stderr = &listErr
	out, err := cmdList.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-tree %s: %w (%s)", commit, err, strings.TrimSpace(listErr.String()))
	}
	var paths []string
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || !strings.HasSuffix(p, "_test.go") || isExcludedTestdata(p) {
			continue
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)

	var batchIn bytes.Buffer
	for _, p := range paths {
		fmt.Fprintf(&batchIn, "%s:%s\n", commit, p)
	}
	cmd := exec.Command("git", "-C", repo, "cat-file", "--batch")
	cmd.Stdin = &batchIn
	batchOut, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git cat-file --batch at %s: %w", commit, err)
	}

	snap := &treeSnapshot{
		files: make(map[string]bool, len(paths)),
		tests: make(map[testID]bool),
	}
	fset := token.NewFileSet()
	r := bufio.NewReader(bytes.NewReader(batchOut))
	for _, p := range paths {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("read git cat-file header for %s: %w", p, err)
		}
		fields := strings.Fields(hdr)
		if len(fields) < 3 || fields[1] != "blob" {
			return nil, fmt.Errorf("unexpected git cat-file header for %s: %q", p, strings.TrimSpace(hdr))
		}
		size, err := strconv.Atoi(fields[2])
		if err != nil {
			return nil, fmt.Errorf("parse size for %s: %w", p, err)
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("read blob %s: %w", p, err)
		}
		// Consume trailing LF after blob payload.
		if _, err := r.ReadByte(); err != nil {
			return nil, fmt.Errorf("read trailer for %s: %w", p, err)
		}
		snap.files[p] = true
		tests, err := parseTestsFromBytes(fset, p, buf)
		if err != nil {
			return nil, err
		}
		for _, id := range tests {
			snap.tests[id] = true
		}
	}
	return snap, nil
}

func snapshotWorktree(repo string) (*treeSnapshot, error) {
	snap := &treeSnapshot{
		files: make(map[string]bool),
		tests: make(map[testID]bool),
	}
	fset := token.NewFileSet()
	for _, root := range unitRoots {
		absRoot := filepath.Join(repo, filepath.FromSlash(root))
		err := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(repo, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			snap.files[rel] = true
			tests, err := parseTestsFromBytes(fset, rel, src)
			if err != nil {
				return err
			}
			for _, id := range tests {
				snap.tests[id] = true
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return snap, nil
}

func isValidAssignment(s string) bool {
	if s == "#1049" || s == "#1054" {
		return true
	}
	if !strings.HasPrefix(s, "slice-") {
		return false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(s, "slice-"))
	return err == nil && n >= 2 && n <= 20
}

func isReviewSlice(s string) bool {
	return strings.HasPrefix(s, "slice-") && isValidAssignment(s)
}

func readCSV(filepath string, wantHeader []string) ([][]string, error) {
	f, err := os.Open(filepath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	r := csv.NewReader(f)
	r.FieldsPerRecord = len(wantHeader)
	records, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath, err)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("%s is empty", filepath)
	}
	for i, h := range wantHeader {
		if records[0][i] != h {
			return nil, fmt.Errorf("%s header column %d is %q, want %q", filepath, i, records[0][i], h)
		}
	}
	return records[1:], nil
}

func check(repo, startCommit, testsPath, filesPath, onlySlice string, finalMode bool) error {
	startSnap, err := snapshotAtCommit(repo, startCommit)
	if err != nil {
		return err
	}
	endSnap, err := snapshotWorktree(repo)
	if err != nil {
		return err
	}
	if len(startSnap.tests) == 0 {
		return fmt.Errorf("start commit %s parsed 0 unit tests", startCommit)
	}
	if len(endSnap.tests) == 0 {
		return errors.New("working tree parsed 0 unit tests")
	}

	testRows, err := readCSV(testsPath, wantTestsHeader)
	if err != nil {
		return err
	}
	fileRows, err := readCSV(filesPath, wantFilesHeader)
	if err != nil {
		return err
	}

	var errs []string
	addErr := func(format string, args ...any) {
		errs = append(errs, fmt.Sprintf(format, args...))
	}

	// Validate unit-test-files.csv
	type fileMeta struct {
		assigned string
		status   string
		row      int
	}
	fileRecs := make(map[string]fileMeta, len(fileRows))
	statusCounts := map[string]int{}
	for idx, row := range fileRows {
		lineNum := idx + 2
		file, pkg, assigned, status := row[0], row[2], row[3], row[4]
		if file == "" {
			addErr("%s:%d: empty file path", filesPath, lineNum)
			continue
		}
		if prev, dup := fileRecs[file]; dup {
			addErr("%s:%d: duplicate file line for %s (first at line %d)", filesPath, lineNum, file, prev.row)
			continue
		}
		if pkg != path.Dir(file) {
			addErr("%s:%d: package %q does not match dirname of %q", filesPath, lineNum, pkg, file)
		}
		if !isValidAssignment(assigned) {
			addErr("%s:%d: invalid assigned_to %q for %s", filesPath, lineNum, assigned, file)
		}
		switch status {
		case "unread", "read", "removed":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: status %q requires a review slice assignment, got %q for %s", filesPath, lineNum, status, assigned, file)
			}
			if status == "unread" && (finalMode || (onlySlice != "" && assigned == onlySlice)) {
				addErr("%s:%d: file %s (%s) is still unread", filesPath, lineNum, file, assigned)
			}
		case "left to #1049":
			if assigned != "#1049" {
				addErr("%s:%d: status %q requires assigned_to #1049, got %q for %s", filesPath, lineNum, status, assigned, file)
			}
		case "left to #1054":
			if assigned != "#1054" {
				addErr("%s:%d: status %q requires assigned_to #1054, got %q for %s", filesPath, lineNum, status, assigned, file)
			}
		default:
			addErr("%s:%d: invalid status %q for %s", filesPath, lineNum, status, file)
		}
		inStart := startSnap.files[file]
		inEnd := endSnap.files[file]
		if !inStart && !inEnd {
			addErr("%s:%d: file %s exists in neither start commit nor working tree", filesPath, lineNum, file)
		}
		if inEnd && status == "removed" {
			addErr("%s:%d: file %s is marked removed but still exists in working tree", filesPath, lineNum, file)
		}
		if inStart && !inEnd && status != "removed" {
			addErr("%s:%d: file %s was removed from working tree but status is %q", filesPath, lineNum, file, status)
		}
		fileRecs[file] = fileMeta{assigned: assigned, status: status, row: lineNum}
		statusCounts[status]++
	}

	allTreeFiles := make(map[string]bool, len(startSnap.files)+len(endSnap.files))
	for f := range startSnap.files {
		allTreeFiles[f] = true
	}
	for f := range endSnap.files {
		allTreeFiles[f] = true
	}
	for _, f := range sortedKeys(allTreeFiles) {
		if _, ok := fileRecs[f]; !ok {
			addErr("%s: missing line for unit test file %s", filesPath, f)
		}
	}

	// Validate unit-tests.csv
	seenStart := make(map[testID]int, len(startSnap.tests))
	seenEnd := make(map[testID]int, len(endSnap.tests))
	type mergedRef struct {
		line int
		from testID
		to   testID
	}
	var mergedRefs []mergedRef
	verdictCounts := map[string]int{}

	for idx, row := range testRows {
		lineNum := idx + 2
		sPkg, sFile, sTest := row[0], row[1], row[2]
		assigned, verdict := row[3], row[4]
		ePkg, eFile, eTest := row[5], row[6], row[7]
		holds, reason, proof := row[8], row[9], row[10]

		if !isValidAssignment(assigned) {
			addErr("%s:%d: invalid assigned_to %q", testsPath, lineNum, assigned)
		}

		hasStart := sPkg != "" || sFile != "" || sTest != ""
		fullStart := sPkg != "" && sFile != "" && sTest != ""
		hasEnd := ePkg != "" || eFile != "" || eTest != ""
		fullEnd := ePkg != "" && eFile != "" && eTest != ""

		if hasStart && !fullStart {
			addErr("%s:%d: partial start identity (%q, %q, %q)", testsPath, lineNum, sPkg, sFile, sTest)
		}
		if hasEnd && !fullEnd {
			addErr("%s:%d: partial end identity (%q, %q, %q)", testsPath, lineNum, ePkg, eFile, eTest)
		}

		sid := testID{pkg: sPkg, file: sFile, name: sTest}
		eid := testID{pkg: ePkg, file: eFile, name: eTest}

		switch verdict {
		case "pending":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: pending verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid != eid {
				addErr("%s:%d: pending row must have matching start and end identity", testsPath, lineNum)
			}
			if finalMode || (onlySlice != "" && assigned == onlySlice) {
				addErr("%s:%d: test %s (%s) is still pending", testsPath, lineNum, sid, assigned)
			}
		case "kept":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: kept verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid != eid {
				addErr("%s:%d: kept row must have matching start and end identity", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" {
				addErr("%s:%d: kept row %s has empty holds phrase", testsPath, lineNum, sid)
			}
		case "removed":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: removed verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || hasEnd {
				addErr("%s:%d: removed row must have start identity and empty end identity", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(proof) == "" {
				addErr("%s:%d: removed row %s must fill holds, reason, and proof", testsPath, lineNum, sid)
			}
		case "merged":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: merged verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid == eid {
				addErr("%s:%d: merged row must have distinct start and end identities", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(proof) == "" {
				addErr("%s:%d: merged row %s must fill holds, reason, and proof", testsPath, lineNum, sid)
			}
			mergedRefs = append(mergedRefs, mergedRef{line: lineNum, from: sid, to: eid})
		case "rewritten":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: rewritten verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd {
				addErr("%s:%d: rewritten row must have start and end identities", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(proof) == "" {
				addErr("%s:%d: rewritten row %s must fill holds, reason, and proof", testsPath, lineNum, sid)
			}
		case "renamed":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: renamed verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid == eid {
				addErr("%s:%d: renamed row must have distinct start and end identities", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" {
				addErr("%s:%d: renamed row %s must fill holds and reason", testsPath, lineNum, sid)
			}
		case "added":
			if !isReviewSlice(assigned) {
				addErr("%s:%d: added verdict requires review slice, got %q", testsPath, lineNum, assigned)
			}
			if hasStart || !fullEnd {
				addErr("%s:%d: added row must have empty start identity and full end identity", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(proof) == "" {
				addErr("%s:%d: added row %s must fill holds, reason, and proof", testsPath, lineNum, eid)
			}
		case "left to #1049":
			if assigned != "#1049" {
				addErr("%s:%d: left to #1049 requires assigned_to #1049, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid != eid {
				addErr("%s:%d: left to #1049 row must have matching start and end identity", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" {
				addErr("%s:%d: left to #1049 row %s must record what it reads (holds) and reason", testsPath, lineNum, sid)
			}
		case "left to #1054":
			if assigned != "#1054" {
				addErr("%s:%d: left to #1054 requires assigned_to #1054, got %q", testsPath, lineNum, assigned)
			}
			if !fullStart || !fullEnd || sid != eid {
				addErr("%s:%d: left to #1054 row must have matching start and end identity", testsPath, lineNum)
			}
			if strings.TrimSpace(holds) == "" || strings.TrimSpace(reason) == "" {
				addErr("%s:%d: left to #1054 row %s must fill holds and reason", testsPath, lineNum, sid)
			}
		default:
			addErr("%s:%d: invalid verdict %q", testsPath, lineNum, verdict)
		}

		if fullStart {
			if prev, dup := seenStart[sid]; dup {
				addErr("%s:%d: duplicate start test %s (first at line %d)", testsPath, lineNum, sid, prev)
			} else {
				seenStart[sid] = lineNum
			}
			if !startSnap.tests[sid] {
				addErr("%s:%d: start test %s not declared at %s", testsPath, lineNum, sid, startCommit)
			}
			if fm, ok := fileRecs[sFile]; ok {
				if fm.status == "left to #1049" && verdict != "left to #1049" {
					addErr("%s:%d: test %s is in #1049 file but verdict is %q", testsPath, lineNum, sid, verdict)
				}
				if fm.status == "left to #1054" && verdict != "left to #1054" {
					addErr("%s:%d: test %s is in #1054 file but verdict is %q", testsPath, lineNum, sid, verdict)
				}
				if isReviewSlice(fm.assigned) && isReviewSlice(assigned) && assigned != fm.assigned {
					addErr("%s:%d: test %s assigned to %s but its file %s is assigned to %s", testsPath, lineNum, sid, assigned, sFile, fm.assigned)
				}
			}
		}

		if fullEnd && verdict != "merged" {
			if prev, dup := seenEnd[eid]; dup {
				addErr("%s:%d: duplicate end test %s (first at line %d)", testsPath, lineNum, eid, prev)
			} else {
				seenEnd[eid] = lineNum
			}
			if !endSnap.tests[eid] {
				addErr("%s:%d: end test %s not declared in working tree", testsPath, lineNum, eid)
			}
		}
		verdictCounts[verdict]++
	}

	for _, ref := range mergedRefs {
		if !endSnap.tests[ref.to] {
			addErr("%s:%d: merged test %s points to missing end test %s", testsPath, ref.line, ref.from, ref.to)
		}
	}

	for _, id := range sortedTestIDs(startSnap.tests) {
		if _, ok := seenStart[id]; !ok {
			addErr("%s: missing start test %s", testsPath, id)
		}
	}
	for _, id := range sortedTestIDs(endSnap.tests) {
		if _, ok := seenEnd[id]; !ok {
			addErr("%s: missing end test %s", testsPath, id)
		}
	}

	if len(errs) > 0 {
		limit := min(len(errs), 50)
		for _, e := range errs[:limit] {
			fmt.Fprintln(os.Stderr, "ERROR:", e)
		}
		if len(errs) > limit {
			fmt.Fprintf(os.Stderr, "... and %d more error(s)\n", len(errs)-limit)
		}
		return fmt.Errorf("record check failed with %d error(s)", len(errs))
	}

	fmt.Printf("OK: start(%s)=%d files/%d tests, end=%d files/%d tests; record=%d test rows, %d file lines\n",
		startCommit[:min(len(startCommit), 9)], len(startSnap.files), len(startSnap.tests),
		len(endSnap.files), len(endSnap.tests), len(testRows), len(fileRows))
	fmt.Print("  verdicts:")
	for _, k := range sortedMapKeys(verdictCounts) {
		fmt.Printf(" %s=%d", k, verdictCounts[k])
	}
	fmt.Println()
	fmt.Print("  files:   ")
	for _, k := range sortedMapKeys(statusCounts) {
		fmt.Printf(" %s=%d", k, statusCounts[k])
	}
	fmt.Println()
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedTestIDs(m map[testID]bool) []testID {
	out := make([]testID, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].file != out[j].file {
			return out[i].file < out[j].file
		}
		return out[i].name < out[j].name
	})
	return out
}

func main() {
	repo := flag.String("repo", ".", "repository root")
	startCommit := flag.String("start", "30b99adefecbb83924447ee59f8ad24533439edf", "start commit hash")
	testsPath := flag.String("tests", "docs/development/test-audit/unit-tests.csv", "path to unit-tests.csv")
	filesPath := flag.String("files", "docs/development/test-audit/unit-test-files.csv", "path to unit-test-files.csv")
	onlySlice := flag.String("slice", "", "require all rows and files assigned to this slice (e.g. slice-2) to be completed")
	finalMode := flag.Bool("final", false, "require no pending tests and no unread files")
	flag.Parse()

	if err := check(*repo, *startCommit, *testsPath, *filesPath, *onlySlice, *finalMode); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
