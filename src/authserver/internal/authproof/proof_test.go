package authproof

import (
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
)

func TestCheckAMRAndSatisfiesNoRememberedBrowser(t *testing.T) {
	cases := []struct {
		name           string
		amr            []string
		amrMalformed   bool
		wantRemembered bool
		wantMalformed  bool
		wantSatisfied  bool
	}{
		{
			name:          "absent amr slice",
			amr:           nil,
			wantSatisfied: true,
		},
		{
			name:          "empty amr slice",
			amr:           []string{},
			wantSatisfied: true,
		},
		{
			name:          "pwd only",
			amr:           []string{"pwd"},
			wantSatisfied: true,
		},
		{
			name:          "pwd and otp",
			amr:           []string{"pwd", "otp"},
			wantSatisfied: true,
		},
		{
			name:          "pwd and recovery_code",
			amr:           []string{"pwd", "recovery_code"},
			wantSatisfied: true,
		},
		{
			name:          "pwd otp and mfa",
			amr:           []string{"pwd", "otp", "mfa"},
			wantSatisfied: true,
		},
		{
			name:           "remembered_browser alone",
			amr:            []string{oidc.AMRRememberedBrowser},
			wantRemembered: true,
			wantSatisfied:  false,
		},
		{
			name:           "pwd and remembered_browser",
			amr:            []string{"pwd", oidc.AMRRememberedBrowser},
			wantRemembered: true,
			wantSatisfied:  false,
		},
		{
			name:           "remembered_browser alongside otp and mfa",
			amr:            []string{"pwd", "otp", "mfa", oidc.AMRRememberedBrowser},
			wantRemembered: true,
			wantSatisfied:  false,
		},
		{
			name:          "case variant is not remembered_browser",
			amr:           []string{"pwd", "REMEMBERED_BROWSER"},
			wantSatisfied: true,
		},
		{
			name:          "substring variant is not remembered_browser",
			amr:           []string{"pwd", "remembered_browser_v2", "not_remembered_browser", "remembered_browser "},
			wantSatisfied: true,
		},
		{
			name:          "malformed flag without remembered_browser",
			amr:           []string{"pwd"},
			amrMalformed:  true,
			wantMalformed: true,
			wantSatisfied: false,
		},
		{
			name:           "malformed flag alongside remembered_browser",
			amr:            []string{"pwd", oidc.AMRRememberedBrowser},
			amrMalformed:   true,
			wantRemembered: true,
			wantMalformed:  true,
			wantSatisfied:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remembered, malformed := CheckAMR(tc.amr, tc.amrMalformed)
			assert.Equal(t, tc.wantRemembered, remembered)
			assert.Equal(t, tc.wantMalformed, malformed)
			assert.Equal(t, tc.wantSatisfied, SatisfiesNoRememberedBrowser(tc.amr, tc.amrMalformed))
		})
	}
}

func TestParseAMRClaimAndCheckAMRClaim(t *testing.T) {
	cases := []struct {
		name           string
		claims         map[string]any
		wantRemembered bool
		wantMalformed  bool
	}{
		{
			name:   "nil claims map",
			claims: nil,
		},
		{
			name:   "absent amr",
			claims: map[string]any{"sub": "u1"},
		},
		{
			name:          "present nil amr",
			claims:        map[string]any{"amr": nil},
			wantMalformed: true,
		},
		{
			name:          "typed nil []any",
			claims:        map[string]any{"amr": ([]any)(nil)},
			wantMalformed: true,
		},
		{
			name:          "typed nil []string",
			claims:        map[string]any{"amr": ([]string)(nil)},
			wantMalformed: true,
		},
		{
			name:          "string instead of array",
			claims:        map[string]any{"amr": oidc.AMRRememberedBrowser},
			wantMalformed: true,
		},
		{
			name:          "number instead of array",
			claims:        map[string]any{"amr": float64(1)},
			wantMalformed: true,
		},
		{
			name:          "[]any with non-string element",
			claims:        map[string]any{"amr": []any{"pwd", float64(2)}},
			wantMalformed: true,
		},
		{
			name:           "[]any with remembered_browser and non-string element",
			claims:         map[string]any{"amr": []any{oidc.AMRRememberedBrowser, float64(2)}},
			wantRemembered: true,
			wantMalformed:  true,
		},
		{
			name:           "[]string with remembered_browser",
			claims:         map[string]any{"amr": []string{"pwd", oidc.AMRRememberedBrowser}},
			wantRemembered: true,
		},
		{
			name:   "empty []any",
			claims: map[string]any{"amr": []any{}},
		},
		{
			name:   "valid []string",
			claims: map[string]any{"amr": []string{"pwd", "otp"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remembered, malformed := CheckAMRClaim(tc.claims)
			assert.Equal(t, tc.wantRemembered, remembered)
			assert.Equal(t, tc.wantMalformed, malformed)
		})
	}
}

func TestEvaluateRecentAuthentication(t *testing.T) {
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	const maxAge = 5 * time.Minute

	cases := []struct {
		name    string
		proof   Proof
		minimum record.ACRLevel
		want    RecentAuthResult
	}{
		{
			name: "exact boundary age == maxAge passes",
			proof: Proof{
				AuthTime:      now.Add(-maxAge).Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Optional,
				AMR:           []string{"pwd"},
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: true,
				Recent:    true,
				Strong:    true,
			},
		},
		{
			name: "age > maxAge by 1 second fails",
			proof: Proof{
				AuthTime:      now.Add(-maxAge - time.Second).Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Optional,
				AMR:           []string{"pwd"},
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    false,
				Strong:    true,
			},
		},
		{
			name: "invalid auth_time fails closed",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: false,
				ACR:           record.ACRLevel2Mandatory,
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    false,
				Strong:    true,
			},
		},
		{
			name: "level1 rejected when level2_optional required",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel1,
				AMR:           []string{"pwd"},
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    true,
				Strong:    false,
			},
		},
		{
			name: "level2_optional rejected when level2_mandatory required",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Optional,
				AMR:           []string{"pwd", "otp"},
			},
			minimum: record.ACRLevel2Mandatory,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    true,
				Strong:    false,
			},
		},
		{
			name: "level2_mandatory satisfies level2_optional",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Mandatory,
				AMR:           []string{"pwd", "otp"},
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: true,
				Recent:    true,
				Strong:    true,
			},
		},
		{
			name: "level1 satisfies level1",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel1,
			},
			minimum: record.ACRLevel1,
			want: RecentAuthResult{
				Satisfied: true,
				Recent:    true,
				Strong:    true,
			},
		},
		{
			name: "unknown proof ACR fails closed",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel("urn:goiabada:level99"),
			},
			minimum: record.ACRLevel1,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    true,
				Strong:    false,
			},
		},
		{
			name: "unknown minimum ACR fails closed",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Mandatory,
			},
			minimum: record.ACRLevel("urn:goiabada:unknown"),
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    true,
				Strong:    false,
			},
		},
		{
			name: "remembered_browser fails even when fresh and level2_mandatory alongside otp and mfa",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Mandatory,
				AMR:           []string{"pwd", "otp", "mfa", oidc.AMRRememberedBrowser},
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied:         false,
				Recent:            true,
				Strong:            true,
				RememberedBrowser: true,
			},
		},
		{
			name: "malformed AMR fails even when fresh and level2_mandatory",
			proof: Proof{
				AuthTime:      now.Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Mandatory,
				AMRMalformed:  true,
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied:    false,
				Recent:       true,
				Strong:       true,
				AMRMalformed: true,
			},
		},
		{
			name: "sub-second past maxAge fails",
			proof: Proof{
				AuthTime:      now.Add(-maxAge).Unix(),
				AuthTimeValid: true,
				ACR:           record.ACRLevel2Optional,
			},
			minimum: record.ACRLevel2Optional,
			want: RecentAuthResult{
				Satisfied: false,
				Recent:    false,
				Strong:    true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evalNow := now
			if tc.name == "sub-second past maxAge fails" {
				evalNow = now.Add(time.Nanosecond)
			}
			got := EvaluateRecentAuthentication(tc.proof, evalNow, maxAge, tc.minimum)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.want.Satisfied, SatisfiesRecentAuthentication(tc.proof, evalNow, maxAge, tc.minimum))
		})
	}
}
