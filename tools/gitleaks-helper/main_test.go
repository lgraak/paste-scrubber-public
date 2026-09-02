package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
	gitleaksregexp "github.com/zricethezav/gitleaks/v8/regexp"
)

const (
	syntheticGitHubPAT  = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1m2N3p4Q5r6S7t8"
	syntheticSonarToken = "sqp_" + "A1b2C3d4E5f6G7h8I9j0K1m2N3p4Q5r6S7t8"
)

func runtimeLowEntropySecret(t *testing.T) string {
	t.Helper()
	var choice [1]byte
	if _, err := rand.Read(choice[:]); err != nil {
		t.Fatal("generate runtime synthetic secret")
	}
	word := []string{"moss", "fern", "clay", "reed"}[int(choice[0])%4]
	return "runtime-" + word + "-" + word
}

func TestHelperSubprocess(t *testing.T) {
	if os.Getenv("PASTE_SCRUBBER_GITLEAKS_HELPER_TEST_PROCESS") != "1" {
		return
	}
	os.Exit(run(os.Stdin, os.Stdout))
}

func TestOneShotAnonymousPipesReturnOnlyContentFreeMetadata(t *testing.T) {
	input := []byte("prefix " + syntheticGitHubPAT + " suffix")
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}
	if result.stderr != "" {
		t.Fatalf("stderr was not empty: %q", result.stderr)
	}
	if strings.Contains(result.stdout, syntheticGitHubPAT) || strings.Contains(result.stdout, "prefix") {
		t.Fatal("stdout contained submitted content")
	}
	if len(result.stdout) > maxMetadataBytes {
		t.Fatalf("stdout length = %d, exceeds %d", len(result.stdout), maxMetadataBytes)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	want := response{
		SchemaVersion:   2,
		GitleaksVersion: gitleaksVersion,
		FindingCount:    1,
		RuleCounts:      []ruleCount{{RuleID: "github-pat", Count: 1}},
		Findings: []findingSpan{{
			RuleID:     "github-pat",
			ByteStart:  len("prefix "),
			ByteEnd:    len("prefix ") + len(syntheticGitHubPAT),
			UTF16Start: len("prefix "),
			UTF16End:   len("prefix ") + len(syntheticGitHubPAT),
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("response = %#v, want %#v", got, want)
	}
}

func TestCompleteMaximumBufferEliminatesFragmentBoundaryLossDeterministically(t *testing.T) {
	line := []byte(syntheticGitHubPAT + "\n")
	input := bytes.Repeat(line, maxInputBytes/len(line))
	input = append(input, bytes.Repeat([]byte{'x'}, maxInputBytes-len(input))...)
	expected := maxInputBytes / len(line)

	var baseline string
	for attempt := 0; attempt < 3; attempt++ {
		result := invokeHelper(t, input)
		if result.exitCode != 0 {
			t.Fatalf("attempt %d exit code = %d, want 0", attempt, result.exitCode)
		}
		if result.stderr != "" {
			t.Fatalf("attempt %d stderr was not empty", attempt)
		}
		if attempt == 0 {
			baseline = result.stdout
		} else if result.stdout != baseline {
			t.Fatalf("attempt %d output was not deterministic", attempt)
		}

		var got response
		if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
			t.Fatalf("attempt %d decode response: %v", attempt, err)
		}
		if got.FindingCount != expected {
			t.Fatalf("attempt %d finding count = %d, want %d", attempt, got.FindingCount, expected)
		}
		wantCounts := []ruleCount{{RuleID: "github-pat", Count: expected}}
		if !reflect.DeepEqual(got.RuleCounts, wantCounts) {
			t.Fatalf("attempt %d rule counts = %#v, want %#v", attempt, got.RuleCounts, wantCounts)
		}
		if len(got.Findings) != expected {
			t.Fatalf("attempt %d spans = %d, want %d", attempt, len(got.Findings), expected)
		}
		if got.Findings[0].ByteStart != 0 || got.Findings[0].ByteEnd != len(syntheticGitHubPAT) {
			t.Fatalf("attempt %d first span = %#v", attempt, got.Findings[0])
		}
		lastStart := (expected - 1) * len(line)
		last := got.Findings[len(got.Findings)-1]
		if last.ByteStart != lastStart || last.ByteEnd != lastStart+len(syntheticGitHubPAT) {
			t.Fatalf("attempt %d last span = %#v", attempt, last)
		}
		if strings.Contains(result.stdout, syntheticGitHubPAT) {
			t.Fatalf("attempt %d stdout contained submitted content", attempt)
		}
		if len(result.stdout) > maxMetadataBytes {
			t.Fatalf("attempt %d stdout length = %d, exceeds %d", attempt, len(result.stdout), maxMetadataBytes)
		}
	}
}

func TestInputFailuresAreBoundedAndContentFree(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		code  string
	}{
		{name: "too large", input: bytes.Repeat([]byte{'q'}, maxInputBytes+1), code: "input_too_large"},
		{name: "invalid UTF-8", input: []byte{0xff, 0xfe, 0xfd}, code: "invalid_utf8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := invokeHelper(t, tt.input)
			if result.exitCode != 2 {
				t.Fatalf("exit code = %d, want 2", result.exitCode)
			}
			if result.stderr != "" {
				t.Fatalf("stderr was not empty: %q", result.stderr)
			}
			var got response
			if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			want := response{SchemaVersion: 2, Error: tt.code}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("response = %#v, want %#v", got, want)
			}
		})
	}
}

func TestDuplicateSecretsMixedLineEndingsAndUnicodeHaveExactCoordinates(t *testing.T) {
	prefix := "α😀\r\nprefix "
	separator := " duplicate\n"
	input := []byte(prefix + syntheticGitHubPAT + separator + syntheticGitHubPAT)
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %#v, want two", got.Findings)
	}

	firstByteStart := len([]byte(prefix))
	secondByteStart := firstByteStart + len(syntheticGitHubPAT) + len([]byte(separator))
	firstUTF16Start := 1 + 2 + len("\r\nprefix ")
	secondUTF16Start := firstUTF16Start + len(syntheticGitHubPAT) + len(separator)
	want := []findingSpan{
		{
			RuleID:     "github-pat",
			ByteStart:  firstByteStart,
			ByteEnd:    firstByteStart + len(syntheticGitHubPAT),
			UTF16Start: firstUTF16Start,
			UTF16End:   firstUTF16Start + len(syntheticGitHubPAT),
		},
		{
			RuleID:     "github-pat",
			ByteStart:  secondByteStart,
			ByteEnd:    secondByteStart + len(syntheticGitHubPAT),
			UTF16Start: secondUTF16Start,
			UTF16End:   secondUTF16Start + len(syntheticGitHubPAT),
		},
	}
	if !reflect.DeepEqual(got.Findings, want) {
		t.Fatalf("findings = %#v, want %#v", got.Findings, want)
	}
}

func TestOwnedAssignmentRuleCoversStrongKeysAndCommonTextualSyntaxes(t *testing.T) {
	tests := []struct {
		line  string
		value string
	}{
		{line: "password=alpha", value: "alpha"},
		{line: "passwd = beta", value: "beta"},
		{line: "passphrase: gamma", value: "gamma"},
		{line: `"client_secret": "delta",`, value: "delta"},
		{line: `'application_key': 'epsilon'`, value: "epsilon"},
		{line: `api_key = "zeta"`, value: "zeta"},
		{line: `api_token='eta'`, value: "eta"},
		{line: "access_token: theta", value: "theta"},
		{line: `auth-token: "iota"`, value: "iota"},
		{line: `refresh.token = 'kappa'`, value: "kappa"},
		{line: "private_key = lambda", value: "lambda"},
		{line: "credentials: mu", value: "mu"},
		{line: "service_secret: nu", value: "nu"},
		{line: `vault_example_secret_key: "xi"`, value: "xi"},
		{line: `vault_example_service_api_token_secret: "omicron"`, value: "omicron"},
	}
	lines := make([]string, 0, len(tests))
	for _, tt := range tests {
		lines = append(lines, tt.line)
	}
	input := []byte("é😀\r\n" + strings.Join(lines, "\r\n"))
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	owned := make([]findingSpan, 0, len(tests))
	for _, finding := range got.Findings {
		if finding.RuleID == ownedAssignmentRuleID {
			owned = append(owned, finding)
		}
	}
	if len(owned) != len(tests) {
		t.Fatalf("owned findings = %#v, want %d", owned, len(tests))
	}
	for index, finding := range owned {
		selected := string(input[finding.ByteStart:finding.ByteEnd])
		if selected != tests[index].value {
			t.Fatalf("finding %d selected %q, want %q", index, selected, tests[index].value)
		}
	}
}

func TestOwnedAssignmentRuleCoversDatedStrongKeysWithExactCoordinates(t *testing.T) {
	tests := []struct {
		line  string
		value string
	}{
		{line: "password_20260814=alpha", value: "alpha"},
		{line: "postgresql_password_20260814 = beta", value: "beta"},
		{line: "secret_key_20260814: gamma", value: "gamma"},
		{line: `application_key_20260814: "delta"`, value: "delta"},
		{line: `"client_secret_20260814": "epsilon"`, value: "epsilon"},
		{line: `api_token_secret_20260814 = 'zeta'`, value: "zeta"},
		{line: "auth_token_20260814=eta", value: "eta"},
		{line: "refresh_token_20260814: theta", value: "theta"},
		{line: "credential_20260814 = iota", value: "iota"},
		{line: `vault_example_database_password_20260814: "kappa"`, value: "kappa"},
		{line: `vault_example_secret_key_20260814: "lambda"`, value: "lambda"},
		{line: `vault_example_backup_application_key_20260814: "mu"`, value: "mu"},
		{line: `vault_example_service_api_token_secret_20260814: "nu"`, value: "nu"},
		{line: `password_20260814 = "alpha"`, value: "alpha"},
	}
	separators := []string{"\r\n", "\n"}
	var source strings.Builder
	source.WriteString("😀雪e\u0301\r\n")
	want := make([]findingSpan, 0, len(tests))
	for index, tt := range tests {
		if index > 0 {
			source.WriteString(separators[index%len(separators)])
		}
		lineStart := source.Len()
		source.WriteString(tt.line)
		valueOffset := strings.Index(tt.line, tt.value)
		if valueOffset < 0 {
			t.Fatalf("fixture %d does not contain its value", index)
		}
		byteStart := lineStart + valueOffset
		prefix := source.String()[:byteStart]
		utf16Start := len(utf16.Encode([]rune(prefix)))
		want = append(want, findingSpan{
			RuleID:     ownedAssignmentRuleID,
			ByteStart:  byteStart,
			ByteEnd:    byteStart + len(tt.value),
			UTF16Start: utf16Start,
			UTF16End:   utf16Start + len(tt.value),
		})
	}
	input := []byte(source.String())
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	owned := make([]findingSpan, 0, len(tests))
	for _, finding := range got.Findings {
		if finding.RuleID == ownedAssignmentRuleID {
			owned = append(owned, finding)
		}
	}
	if !reflect.DeepEqual(owned, want) {
		t.Fatalf("owned findings = %#v, want %#v", owned, want)
	}
}

func TestOwnedAssignmentRuleCoversComposeListMappingAndPassKeysWithExactCoordinates(t *testing.T) {
	duplicateValue := runtimeLowEntropySecret(t)
	tests := []struct {
		line  string
		value string
	}{
		{line: "      - MYSQL_ROOT_PASSWORD=" + runtimeLowEntropySecret(t), value: ""},
		{line: "      MYSQL_ROOT_PASSWORD: \"" + runtimeLowEntropySecret(t) + "\"", value: ""},
		{line: "      - IPAM_DATABASE_PASS = '" + runtimeLowEntropySecret(t) + "'", value: ""},
		{line: "      IPAM_DATABASE_PASS: " + runtimeLowEntropySecret(t), value: ""},
		{line: "\t- DB_PASS=" + duplicateValue, value: duplicateValue},
		{line: "\t- DB_PASS=" + duplicateValue, value: duplicateValue},
		{line: "SMTP_PASS: '" + runtimeLowEntropySecret(t) + "'", value: ""},
		{line: "  - CLIENT_SECRET: \"" + runtimeLowEntropySecret(t) + "\"", value: ""},
		{line: "API_TOKEN = " + runtimeLowEntropySecret(t), value: ""},
		{line: "- SECRET_KEY=" + runtimeLowEntropySecret(t), value: ""},
		{line: "- MYSQL_ROOT_PASSWORD_20260814 = \"" + runtimeLowEntropySecret(t) + "\"", value: ""},
	}
	for index := range tests {
		if tests[index].value != "" {
			continue
		}
		valueStart := strings.Index(tests[index].line, "runtime-")
		if valueStart < 0 {
			t.Fatalf("fixture %d has no runtime synthetic value", index)
		}
		valueEnd := valueStart
		for valueEnd < len(tests[index].line) && tests[index].line[valueEnd] != '\'' && tests[index].line[valueEnd] != '"' {
			valueEnd++
		}
		tests[index].value = tests[index].line[valueStart:valueEnd]
	}

	separators := []string{"\r\n", "\n", "\r\n"}
	var source strings.Builder
	source.WriteString("😀雪e\u0301\r\nservices:\n  example:\r\n    environment:\n")
	want := make([]findingSpan, 0, len(tests))
	for index, tt := range tests {
		if index > 0 {
			source.WriteString(separators[index%len(separators)])
		}
		lineStart := source.Len()
		source.WriteString(tt.line)
		valueOffset := strings.Index(tt.line, tt.value)
		if valueOffset < 0 {
			t.Fatalf("fixture %d does not contain its synthetic value", index)
		}
		byteStart := lineStart + valueOffset
		utf16Start := len(utf16.Encode([]rune(source.String()[:byteStart])))
		want = append(want, findingSpan{
			RuleID:     ownedAssignmentRuleID,
			ByteStart:  byteStart,
			ByteEnd:    byteStart + len(tt.value),
			UTF16Start: utf16Start,
			UTF16End:   utf16Start + len(tt.value),
		})
	}

	input := []byte(source.String())
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}
	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	owned := make([]findingSpan, 0, len(tests))
	for _, finding := range got.Findings {
		if finding.RuleID == ownedAssignmentRuleID {
			owned = append(owned, finding)
		}
	}
	if !reflect.DeepEqual(owned, want) {
		t.Fatalf("owned finding coordinates differ: got %#v, want %#v", owned, want)
	}
}

func TestOwnedAssignmentRuleCorpusIdentity(t *testing.T) {
	got := fmt.Sprintf("%x", sha256.Sum256([]byte(ownedAssignmentRegex.String())))
	const want = "baf9d9ac69feeaa7539c6884bc81406f03ba0945fbbbcb2a90219e089748b5c0"
	if got != want {
		t.Fatalf("owned rule corpus SHA-256 = %s, want %s", got, want)
	}
}

func TestOwnedAssignmentRuleRetainsPlaceholderPolicyForDatedAndComposeKeys(t *testing.T) {
	values := []string{
		"YOUR_MYSQL_ROOT_PASSWORD",
		"YOUR_PHPIPAM_DB_PASSWORD",
		"Redacted",
		"REDACTED",
		"<redacted>",
		"example",
		"${COMPOSE_SECRET}",
		"null",
		"true",
		"false",
	}
	input := make([]string, 0, len(values)*4)
	for _, value := range values {
		input = append(
			input,
			"password = "+value,
			"password_20260814 = "+value,
			"- MYSQL_ROOT_PASSWORD="+value,
			"- IPAM_DATABASE_PASS="+value,
		)
	}
	result := invokeHelper(t, []byte(strings.Join(input, "\n")))
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	counts := make(map[string]int)
	for _, finding := range got.Findings {
		if finding.RuleID != ownedAssignmentRuleID {
			continue
		}
		selected := strings.Join(input, "\n")[finding.ByteStart:finding.ByteEnd]
		counts[selected]++
	}
	want := map[string]int{
		"YOUR_MYSQL_ROOT_PASSWORD": 4,
		"YOUR_PHPIPAM_DB_PASSWORD": 4,
		"Redacted":                 4,
		"REDACTED":                 4,
		"<redacted>":               4,
		"example":                  4,
	}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("placeholder findings = %#v, want %#v", counts, want)
	}
}

func TestOwnedAssignmentRuleRejectsWeakKeysAndVaultProvenanceAlone(t *testing.T) {
	input := []byte(strings.Join([]string{
		`username = "operator"`,
		`public_key = "identifier"`,
		`password_hint = "first pet"`,
		`api_key_file = "local-path"`,
		`secret_name = "database"`,
		`vault_address = "local-endpoint"`,
		`vault_policy = "reader"`,
		`vault_region = "west"`,
		`password_policy_20260814 = true`,
		`password_min_length_20260814 = 16`,
		`password_rotation_days_20260814 = 90`,
		`secret_rotation_interval_20260814 = 30`,
		`secret_scanning_enabled_20260814 = true`,
		`client_secret_required_20260814 = false`,
		`api_key_required_20260814 = false`,
		`token_expiration_seconds_20260814 = 3600`,
		`vault_example_backup_key_id_20260814 = identifier`,
		`vault_example_service_client_id = identifier`,
		`password_v2 = value`,
		`password_version2 = value`,
		`PASS_COUNT = 3`,
		`PASS_THROUGH = false`,
		`BYPASS_MODE = true`,
		`PASSWORD_POLICY_ENABLED = true`,
		`PASSWORD_MIN_LENGTH = 16`,
		`- PASS_COUNT=3`,
		`- PASS_THROUGH=false`,
		`- BYPASS_MODE: true`,
		`- PASSWORD_POLICY_ENABLED=true`,
		`- PASSWORD_MIN_LENGTH: 16`,
		`- ordinary list content`,
		`password_20260814 = "unterminated`,
		`password_20260814 = 'unterminated`,
		`"password_20260814 = value`,
		`the password is written elsewhere`,
	}, "\n"))
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, finding := range got.Findings {
		if finding.RuleID == ownedAssignmentRuleID {
			t.Fatalf("weak contextual input produced owned finding: %#v", finding)
		}
	}
}

func TestOwnedAssignmentRuleRejectsMaximumBenignPassMetadataCorpus(t *testing.T) {
	benign := []byte(strings.Join([]string{
		"- PASS_COUNT=3",
		"- PASS_THROUGH=false",
		"- BYPASS_MODE=true",
		"- PASSWORD_POLICY_ENABLED=true",
		"- PASSWORD_MIN_LENGTH=16",
	}, "\n") + "\n")
	input := bytes.Repeat(benign, maxInputBytes/len(benign)+1)
	input = input[:maxInputBytes]
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}
	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for _, finding := range got.Findings {
		if finding.RuleID == ownedAssignmentRuleID {
			t.Fatal("maximum benign metadata corpus produced an owned finding")
		}
	}
}

func TestOwnedAssignmentFindingDensityFailsClosedBeforeMetadataOverflow(t *testing.T) {
	input := []byte(strings.Repeat("- DB_PASS=low-value\n", 8_192))
	result := invokeHelper(t, input)
	if result.exitCode != 3 {
		t.Fatalf("helper exit code = %d, want content-free metadata overflow", result.exitCode)
	}
	if result.stdout != "" || result.stderr != "" {
		t.Fatal("finding-density overflow emitted output")
	}
}

func TestOwnedAssignmentRuleDoesNotChangeUpstreamCorpus(t *testing.T) {
	upstream, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		t.Fatalf("initialize upstream detector: %v", err)
	}
	extended, err := newDetector()
	if err != nil {
		t.Fatalf("initialize extended detector: %v", err)
	}
	if len(extended.Config.Rules) != len(upstream.Config.Rules)+1 {
		t.Fatalf("extended rule count = %d, want upstream %d plus one", len(extended.Config.Rules), len(upstream.Config.Rules))
	}
	for ruleID, upstreamRule := range upstream.Config.Rules {
		extendedRule, ok := extended.Config.Rules[ruleID]
		if !ok {
			t.Fatalf("upstream rule %q is missing", ruleID)
		}
		if (extendedRule.Regex == nil) != (upstreamRule.Regex == nil) {
			t.Fatalf("upstream rule %q regex presence changed", ruleID)
		}
		if extendedRule.Regex != nil && extendedRule.Regex.String() != upstreamRule.Regex.String() {
			t.Fatalf("upstream rule %q regex changed", ruleID)
		}
		if extendedRule.SecretGroup != upstreamRule.SecretGroup ||
			extendedRule.Entropy != upstreamRule.Entropy {
			t.Fatalf("upstream rule %q changed", ruleID)
		}
	}
}

func TestPinnedDefaultExplicitSecretGroupHasExactCoordinates(t *testing.T) {
	prefix := "sonar.token = \""
	input := []byte(prefix + syntheticSonarToken + "\"")
	result := invokeHelper(t, input)
	if result.exitCode != 0 {
		t.Fatalf("helper exit code = %d, want 0", result.exitCode)
	}

	var got response
	if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	want := []findingSpan{{
		RuleID:     "sonar-api-token",
		ByteStart:  len(prefix),
		ByteEnd:    len(prefix) + len(syntheticSonarToken),
		UTF16Start: len(prefix),
		UTF16End:   len(prefix) + len(syntheticSonarToken),
	}}
	if !reflect.DeepEqual(got.Findings, want) {
		t.Fatalf("findings = %#v, want %#v", got.Findings, want)
	}
}

func TestPinnedDefaultCorpusHasOneExplicitSecretGroup(t *testing.T) {
	detector, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		t.Fatalf("initialize detector: %v", err)
	}
	count := 0
	for _, rule := range detector.Config.Rules {
		if rule.SecretGroup == 0 {
			continue
		}
		count++
		if rule.RuleID != "sonar-api-token" || rule.SecretGroup != 2 {
			t.Fatalf("unexpected explicit secret group: %s group %d", rule.RuleID, rule.SecretGroup)
		}
	}
	if count != 1 {
		t.Fatalf("explicit secret-group rule count = %d, want 1", count)
	}
}

func TestOutputOrderingIsDeterministicAcrossRules(t *testing.T) {
	input := []byte("sonar.token=\"" + syntheticSonarToken + "\"\n" + syntheticGitHubPAT)
	var baseline string
	for attempt := 0; attempt < 3; attempt++ {
		result := invokeHelper(t, input)
		if result.exitCode != 0 {
			t.Fatalf("attempt %d exit code = %d, want 0", attempt, result.exitCode)
		}
		if attempt == 0 {
			baseline = result.stdout
		} else if result.stdout != baseline {
			t.Fatalf("attempt %d output was not deterministic", attempt)
		}
	}
}

func TestImplicitSecretGroupUsesFirstNonEmptyCapture(t *testing.T) {
	rule := config.Rule{
		RuleID: "implicit-group",
		Regex:  gitleaksregexp.MustCompile(`(?:key=([A-Z]{4})|token=([A-Z]{4}))`),
	}
	input := []byte("key=ABCD token=WXYZ")
	detector := detectorForRule(rule)
	findings := detector.DetectBytes(input)
	spans, err := deriveFindingSpans(input, detector, findings)
	if err != nil {
		t.Fatalf("derive spans: %v", err)
	}
	want := []findingSpan{
		{RuleID: rule.RuleID, ByteStart: 4, ByteEnd: 8, UTF16Start: 4, UTF16End: 8},
		{RuleID: rule.RuleID, ByteStart: 15, ByteEnd: 19, UTF16Start: 15, UTF16End: 19},
	}
	if !reflect.DeepEqual(spans, want) {
		t.Fatalf("spans = %#v, want %#v", spans, want)
	}
}

func TestImplicitSecretGroupSkipsMatchedEmptyCapture(t *testing.T) {
	rule := config.Rule{
		RuleID: "implicit-empty-group",
		Regex:  gitleaksregexp.MustCompile(`value=()([A-Z]{4})`),
	}
	input := []byte("value=ABCD")
	detector := detectorForRule(rule)
	spans, err := deriveFindingSpans(input, detector, detector.DetectBytes(input))
	if err != nil {
		t.Fatalf("derive spans: %v", err)
	}
	want := []findingSpan{{
		RuleID: rule.RuleID, ByteStart: 6, ByteEnd: 10, UTF16Start: 6, UTF16End: 10,
	}}
	if !reflect.DeepEqual(spans, want) {
		t.Fatalf("spans = %#v, want %#v", spans, want)
	}
}

func TestMatchedEmptyExplicitSecretGroupHasZeroLengthSpan(t *testing.T) {
	rule := config.Rule{
		RuleID:      "explicit-empty-group",
		Regex:       gitleaksregexp.MustCompile(`value=()`),
		SecretGroup: 1,
	}
	input := []byte("value=")
	detector := detectorForRule(rule)
	spans, err := deriveFindingSpans(input, detector, detector.DetectBytes(input))
	if err != nil {
		t.Fatalf("derive spans: %v", err)
	}
	want := []findingSpan{{
		RuleID: rule.RuleID, ByteStart: 6, ByteEnd: 6, UTF16Start: 6, UTF16End: 6,
	}}
	if !reflect.DeepEqual(spans, want) {
		t.Fatalf("spans = %#v, want %#v", spans, want)
	}
}

func TestNewlineTrimSemanticsRemainExact(t *testing.T) {
	rule := config.Rule{
		RuleID: "newline-trim",
		Regex:  gitleaksregexp.MustCompile("\\n(secret)\\n"),
	}
	input := []byte("prefix\nsecret\nsuffix")
	detector := detectorForRule(rule)
	findings := detector.DetectBytes(input)
	spans, err := deriveFindingSpans(input, detector, findings)
	if err != nil {
		t.Fatalf("derive spans: %v", err)
	}
	want := []findingSpan{{
		RuleID:     rule.RuleID,
		ByteStart:  len("prefix\n"),
		ByteEnd:    len("prefix\nsecret"),
		UTF16Start: len("prefix\n"),
		UTF16End:   len("prefix\nsecret"),
	}}
	if !reflect.DeepEqual(spans, want) {
		t.Fatalf("spans = %#v, want %#v", spans, want)
	}
}

func TestUnmatchedExplicitSecretGroupFailsClosed(t *testing.T) {
	rule := config.Rule{
		RuleID:      "unmatched-explicit-group",
		Regex:       gitleaksregexp.MustCompile(`value=(?:([A-Z]+)|[0-9]+)`),
		SecretGroup: 1,
	}
	input := []byte("value=1234")
	detector := detectorForRule(rule)
	findings := detector.DetectBytes(input)
	if len(findings) != 1 || findings[0].Secret != "" {
		t.Fatalf("findings = %#v, want one empty selected secret", findings)
	}
	if _, err := deriveFindingSpans(input, detector, findings); err == nil {
		t.Fatal("derive spans succeeded for a selected group with no source span")
	}
}

func detectorForRule(rule config.Rule) *detect.Detector {
	detector := detect.NewDetector(config.Config{
		Rules:    map[string]config.Rule{rule.RuleID: rule},
		Keywords: map[string]struct{}{},
	})
	detector.MaxDecodeDepth = 0
	detector.Redact = 0
	return detector
}

type helperResult struct {
	exitCode int
	stdout   string
	stderr   string
}

func invokeHelper(t *testing.T, input []byte) helperResult {
	t.Helper()
	controlledDir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSubprocess$")
	cmd.Dir = controlledDir
	cmd.Env = append(os.Environ(),
		"PASTE_SCRUBBER_GITLEAKS_HELPER_TEST_PROCESS=1",
		"TEMP="+controlledDir,
		"TMP="+controlledDir,
		"TMPDIR="+controlledDir,
		"GOPROXY=off",
		"GOSUMDB=off",
	)
	cmd.Stdin = bytes.NewReader(input)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("start helper subprocess: %v", err)
		}
		exitCode = exitError.ExitCode()
	}

	entries, readErr := os.ReadDir(controlledDir)
	if readErr != nil {
		t.Fatalf("inventory controlled directory: %v", readErr)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, filepath.Base(entry.Name()))
		}
		t.Fatalf("helper created controlled-directory entries: %v", names)
	}

	return helperResult{exitCode: exitCode, stdout: stdout.String(), stderr: stderr.String()}
}
