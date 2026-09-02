package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"unicode/utf8"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
	gitleaksregexp "github.com/zricethezav/gitleaks/v8/regexp"
	"github.com/zricethezav/gitleaks/v8/report"
)

const (
	maxInputBytes         = 262_144
	maxMetadataBytes      = 1_048_576
	gitleaksVersion       = "v8.30.1"
	ownedAssignmentRuleID = "paste-scrubber-generic-secret-assignment"
)

const secretBearingKeyPattern = `(?:[a-z0-9]+[_.-])*(?:password|passwd|passphrase|pass|client[_.-]secret|secret[_.-]key|application[_.-]key|api[_.-]key|api[_.-]token|access[_.-]token|auth[_.-]token|refresh[_.-]token|private[_.-]key|credentials?|[a-z0-9]+[_.-]secret)`
const benignSecretKeySuffixPattern = `(?:_[0-9]{8})?`
const unquotedSecretValuePattern = `(?:[^\s#;,"'}\]\r\n$][^\s#;,"'}\]\r\n]*|\$[^{\s#;,"'}\]\r\n][^\s#;,"'}\]\r\n]*)`

var ownedAssignmentRegex = gitleaksregexp.MustCompile(
	`(?im)^[\t ]*(?:-[\t ]+)?(?:"` + secretBearingKeyPattern + benignSecretKeySuffixPattern + `"|'` + secretBearingKeyPattern + benignSecretKeySuffixPattern + `'|` + secretBearingKeyPattern + benignSecretKeySuffixPattern + `)[\t ]*(?:=|:)[\t ]*(?:"((?:\\.|[^"\\\r\n])+?)"|'((?:\\.|[^'\\\r\n])+?)'|(` + unquotedSecretValuePattern + `))`,
)

type ruleCount struct {
	RuleID string `json:"rule_id"`
	Count  int    `json:"count"`
}

type findingSpan struct {
	RuleID     string `json:"rule_id"`
	ByteStart  int    `json:"byte_start"`
	ByteEnd    int    `json:"byte_end"`
	UTF16Start int    `json:"utf16_start"`
	UTF16End   int    `json:"utf16_end"`
}

type response struct {
	SchemaVersion   int           `json:"schema_version"`
	GitleaksVersion string        `json:"gitleaks_version,omitempty"`
	FindingCount    int           `json:"finding_count,omitempty"`
	RuleCounts      []ruleCount   `json:"rule_counts,omitempty"`
	Findings        []findingSpan `json:"findings,omitempty"`
	Error           string        `json:"error,omitempty"`
}

func main() {
	os.Exit(run(os.Stdin, os.Stdout))
}

func run(stdin io.Reader, stdout io.Writer) int {
	input, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil {
		return writeError(stdout, "input_read_failed")
	}
	if len(input) > maxInputBytes {
		return writeError(stdout, "input_too_large")
	}
	if !utf8.Valid(input) {
		return writeError(stdout, "invalid_utf8")
	}

	detector, err := newDetector()
	if err != nil {
		return writeError(stdout, "engine_initialization_failed")
	}
	detector.MaxArchiveDepth = 0
	detector.MaxDecodeDepth = 0
	detector.Redact = 0

	findings := detector.DetectBytes(input)
	spans, err := deriveFindingSpans(input, detector, findings)
	if err != nil {
		return writeError(stdout, "span_contract_failed")
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].ByteStart != spans[j].ByteStart {
			return spans[i].ByteStart < spans[j].ByteStart
		}
		if spans[i].ByteEnd != spans[j].ByteEnd {
			return spans[i].ByteEnd < spans[j].ByteEnd
		}
		return spans[i].RuleID < spans[j].RuleID
	})
	counts := make(map[string]int)
	for _, finding := range findings {
		counts[finding.RuleID]++
	}
	ruleIDs := make([]string, 0, len(counts))
	for ruleID := range counts {
		ruleIDs = append(ruleIDs, ruleID)
	}
	sort.Strings(ruleIDs)
	ruleCounts := make([]ruleCount, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		ruleCounts = append(ruleCounts, ruleCount{RuleID: ruleID, Count: counts[ruleID]})
	}

	result := response{
		SchemaVersion:   2,
		GitleaksVersion: gitleaksVersion,
		FindingCount:    len(findings),
		RuleCounts:      ruleCounts,
		Findings:        spans,
	}
	return writeResponse(stdout, result, 0)
}

func newDetector() (*detect.Detector, error) {
	defaultDetector, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, err
	}
	cfg := defaultDetector.Config
	if _, exists := cfg.Rules[ownedAssignmentRuleID]; exists {
		return nil, errors.New("owned rule ID collides with the upstream corpus")
	}
	rule := config.Rule{
		RuleID:      ownedAssignmentRuleID,
		Description: "Paste Scrubber-owned strongly secret-bearing assignment",
		Regex:       ownedAssignmentRegex,
		Tags:        []string{"paste-scrubber", "secret-assignment"},
	}
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	cfg.Rules[rule.RuleID] = rule
	return detect.NewDetector(cfg), nil
}

func writeError(stdout io.Writer, code string) int {
	return writeResponse(stdout, response{SchemaVersion: 2, Error: code}, 2)
}

func deriveFindingSpans(input []byte, detector *detect.Detector, findings []report.Finding) ([]findingSpan, error) {
	utf16Offsets, err := buildUTF16Offsets(input)
	if err != nil {
		return nil, err
	}

	lineBases := []int{0}
	for index, value := range input {
		if value == '\n' {
			// Gitleaks columns after the first line are relative to the byte
			// containing the previous LF, not the byte following it.
			lineBases = append(lineBases, index)
		}
	}

	matchCache := make(map[string]map[int][]int)
	source := string(input)
	spans := make([]findingSpan, 0, len(findings))
	for _, finding := range findings {
		rule, ok := detector.Config.Rules[finding.RuleID]
		if !ok || rule.Regex == nil {
			return nil, errors.New("finding rule is unavailable")
		}
		if finding.StartLine < 0 || finding.StartLine >= len(lineBases) || finding.StartColumn < 1 {
			return nil, errors.New("finding match location is invalid")
		}

		matchStart := lineBases[finding.StartLine] + finding.StartColumn - 1
		if matchStart < 0 || matchStart > len(input) {
			return nil, errors.New("finding match start is outside input")
		}

		matchesByStart, ok := matchCache[finding.RuleID]
		if !ok {
			matchesByStart = make(map[int][]int)
			for _, indices := range rule.Regex.FindAllStringSubmatchIndex(source, -1) {
				matchesByStart[indices[0]] = indices
			}
			matchCache[finding.RuleID] = matchesByStart
		}
		indices, ok := matchesByStart[matchStart]
		if !ok || len(indices) < 2 || indices[1] > len(input) {
			return nil, errors.New("accepted finding cannot be mapped to its regex match")
		}

		trimmedStart, trimmedEnd := indices[0], indices[1]
		for trimmedStart < trimmedEnd && input[trimmedStart] == '\n' {
			trimmedStart++
		}
		for trimmedEnd > trimmedStart && input[trimmedEnd-1] == '\n' {
			trimmedEnd--
		}
		trimmedMatch := string(input[trimmedStart:trimmedEnd])
		if finding.Match != trimmedMatch {
			return nil, errors.New("retained match differs from reconstructed match")
		}

		secretStart, secretEnd := trimmedStart, trimmedEnd
		groups := rule.Regex.FindStringSubmatchIndex(trimmedMatch)
		if len(groups) >= 4 {
			if rule.SecretGroup > 0 {
				groupIndex := rule.SecretGroup * 2
				if groupIndex+1 >= len(groups) || groups[groupIndex] < 0 || groups[groupIndex+1] < 0 {
					return nil, errors.New("selected secret group has no source span")
				}
				secretStart = trimmedStart + groups[groupIndex]
				secretEnd = trimmedStart + groups[groupIndex+1]
			} else {
				for groupIndex := 2; groupIndex+1 < len(groups); groupIndex += 2 {
					if groups[groupIndex] >= 0 && groups[groupIndex+1] > groups[groupIndex] {
						secretStart = trimmedStart + groups[groupIndex]
						secretEnd = trimmedStart + groups[groupIndex+1]
						break
					}
				}
			}
		}

		if string(input[secretStart:secretEnd]) != finding.Secret {
			return nil, errors.New("reconstructed span differs from accepted secret")
		}
		if utf16Offsets[secretStart] < 0 || utf16Offsets[secretEnd] < 0 {
			return nil, errors.New("secret span is not aligned to UTF-8 code point boundaries")
		}
		spans = append(spans, findingSpan{
			RuleID:     finding.RuleID,
			ByteStart:  secretStart,
			ByteEnd:    secretEnd,
			UTF16Start: utf16Offsets[secretStart],
			UTF16End:   utf16Offsets[secretEnd],
		})
	}
	return spans, nil
}

func buildUTF16Offsets(input []byte) ([]int, error) {
	if !utf8.Valid(input) {
		return nil, errors.New("input is not valid UTF-8")
	}
	offsets := make([]int, len(input)+1)
	for index := range offsets {
		offsets[index] = -1
	}
	offsets[0] = 0
	byteIndex := 0
	utf16Index := 0
	for byteIndex < len(input) {
		r, size := utf8.DecodeRune(input[byteIndex:])
		if r > 0xffff {
			utf16Index += 2
		} else {
			utf16Index++
		}
		byteIndex += size
		offsets[byteIndex] = utf16Index
	}
	return offsets, nil
}

func writeResponse(stdout io.Writer, result response, exitCode int) int {
	var encoded bytes.Buffer
	if err := json.NewEncoder(&encoded).Encode(result); err != nil {
		return 3
	}
	if encoded.Len() > maxMetadataBytes {
		return 3
	}
	if _, err := stdout.Write(encoded.Bytes()); err != nil {
		return 3
	}
	return exitCode
}
