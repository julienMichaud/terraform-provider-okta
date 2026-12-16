package idaas

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/okta/terraform-provider-okta/sdk"
	"github.com/stretchr/testify/require"
)

func mfaPolicySchemasForTest() []struct {
	name   string
	schema map[string]*schema.Schema
} {
	return []struct {
		name   string
		schema map[string]*schema.Schema
	}{
		{"okta_policy_mfa", resourcePolicyMfa().Schema},
		{"okta_policy_mfa_default", resourcePolicyMfaDefault().Schema},
	}
}

func TestBuildSettings_OktaVerifyBreakdownKeys(t *testing.T) {
	for _, tt := range mfaPolicySchemasForTest() {
		t.Run(tt.name, func(t *testing.T) {
			raw := map[string]interface{}{
				"is_oie":                     true,
				sdk.OktaVerifyFastPassFactor: map[string]interface{}{"enroll": "REQUIRED"},
				sdk.OktaVerifyPushFactor:     map[string]interface{}{"enroll": "OPTIONAL"},
				sdk.OktaVerifyTotpFactor:     map[string]interface{}{"enroll": "NOT_ALLOWED"},
			}
			d := schema.TestResourceDataRaw(t, tt.schema, raw)

			settings := buildSettings(d)
			if settings == nil {
				t.Fatalf("buildSettings returned nil")
			}
			if settings.Type != "AUTHENTICATORS" {
				t.Errorf("expected Type AUTHENTICATORS, got %q", settings.Type)
			}

			enrollByKey := map[string]string{}
			for _, a := range settings.Authenticators {
				enrollByKey[a.Key] = a.Enroll.Self
			}

			want := map[string]string{
				sdk.OktaVerifyFastPassFactor: "REQUIRED",
				sdk.OktaVerifyPushFactor:     "OPTIONAL",
				sdk.OktaVerifyTotpFactor:     "NOT_ALLOWED",
			}
			for key, enroll := range want {
				if got := enrollByKey[key]; got != enroll {
					t.Errorf("expected %s enroll %q, got %q", key, enroll, got)
				}
			}
			if _, ok := enrollByKey[sdk.OktaVerifyFactor]; ok {
				t.Errorf("did not expect combined %s key in authenticators, got %v", sdk.OktaVerifyFactor, enrollByKey)
			}
		})
	}
}

func TestSyncSettings_OktaVerifyBreakdownKeys(t *testing.T) {
	for _, tt := range mfaPolicySchemasForTest() {
		t.Run(tt.name, func(t *testing.T) {
			d := schema.TestResourceDataRaw(t, tt.schema, map[string]interface{}{})

			settings := &sdk.SdkPolicySettings{
				Type: "AUTHENTICATORS",
				Authenticators: []*sdk.PolicyAuthenticator{
					{Key: sdk.OktaVerifyFastPassFactor, Enroll: &sdk.Enroll{Self: "REQUIRED"}},
					{Key: sdk.OktaVerifyPushFactor, Enroll: &sdk.Enroll{Self: "OPTIONAL"}},
					{Key: sdk.OktaVerifyTotpFactor, Enroll: &sdk.Enroll{Self: "NOT_ALLOWED"}},
				},
			}
			syncSettings(d, settings)

			checks := map[string]string{
				sdk.OktaVerifyFastPassFactor: "REQUIRED",
				sdk.OktaVerifyPushFactor:     "OPTIONAL",
				sdk.OktaVerifyTotpFactor:     "NOT_ALLOWED",
			}
			for key, want := range checks {
				got, _ := d.Get(key).(map[string]interface{})
				if got["enroll"] != want {
					t.Errorf("expected %s enroll %q, got %q", key, want, got["enroll"])
				}
			}

			combined, _ := d.Get(sdk.OktaVerifyFactor).(map[string]interface{})
			if len(combined) != 0 {
				t.Errorf("expected combined %s to be empty, got %v", sdk.OktaVerifyFactor, combined)
			}
		})
	}
}

func TestSyncSettings_CombinedOktaVerifyKeyStillRoundTrips(t *testing.T) {
	for _, tt := range mfaPolicySchemasForTest() {
		t.Run(tt.name, func(t *testing.T) {
			d := schema.TestResourceDataRaw(t, tt.schema, map[string]interface{}{})

			settings := &sdk.SdkPolicySettings{
				Type: "AUTHENTICATORS",
				Authenticators: []*sdk.PolicyAuthenticator{
					{Key: sdk.OktaVerifyFactor, Enroll: &sdk.Enroll{Self: "OPTIONAL"}},
				},
			}
			syncSettings(d, settings)

			combined, _ := d.Get(sdk.OktaVerifyFactor).(map[string]interface{})
			if combined["enroll"] != "OPTIONAL" {
				t.Errorf("expected combined %s enroll OPTIONAL, got %q", sdk.OktaVerifyFactor, combined["enroll"])
			}

			for _, key := range []string{sdk.OktaVerifyFastPassFactor, sdk.OktaVerifyPushFactor, sdk.OktaVerifyTotpFactor} {
				got, _ := d.Get(key).(map[string]interface{})
				if len(got) != 0 {
					t.Errorf("expected %s to be empty, got %v", key, got)
				}
			}
		})
	}
}

func TestMfaPolicy_OktaVerifyConfiguration(t *testing.T) {
	const combined = "okta_verify"
	const fastpass = "okta_verify_fastpass"
	const push = "okta_verify_push"
	const totp = "okta_verify_totp"

	tests := []struct {
		name          string
		keys          []string
		conflictsWith string
	}{
		{name: "omitted"},
		{name: "combined only", keys: []string{combined}},
		{name: "FastPass only", keys: []string{fastpass}},
		{name: "Push only", keys: []string{push}},
		{name: "TOTP only", keys: []string{totp}},
		{name: "all split keys", keys: []string{fastpass, push, totp}},
		{name: "combined with FastPass", keys: []string{combined, fastpass}, conflictsWith: fastpass},
		{name: "combined with Push", keys: []string{combined, push}, conflictsWith: push},
		{name: "combined with TOTP", keys: []string{combined, totp}, conflictsWith: totp},
	}
	for _, policy := range []struct {
		name        string
		resource    *schema.Resource
		requireName bool
	}{
		{name: "okta_policy_mfa", resource: resourcePolicyMfa(), requireName: true},
		{name: "okta_policy_mfa_default", resource: resourcePolicyMfaDefault()},
	} {
		t.Run(policy.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					raw := map[string]interface{}{"is_oie": true}
					if policy.requireName {
						raw["name"] = "test enrollment policy"
					}
					for _, key := range tt.keys {
						raw[key] = map[string]interface{}{"enroll": "OPTIONAL"}
					}
					diags := policy.resource.Validate(terraform.NewResourceConfigRaw(raw))
					if tt.conflictsWith == "" {
						require.False(t, diags.HasError(), "unexpected validation diagnostics: %+v", diags)
						return
					}
					combinedConflict := fmt.Sprintf("%q: conflicts with %s", combined, tt.conflictsWith)
					splitConflict := fmt.Sprintf("%q: conflicts with %s", tt.conflictsWith, combined)
					for _, d := range diags {
						if d.Severity == diag.Error && (d.Detail == combinedConflict || d.Detail == splitConflict) {
							return
						}
					}
					t.Fatalf("expected a conflict between %s and %s, got %+v", combined, tt.conflictsWith, diags)
				})
			}
		})
	}
}

func TestMfaPolicy_OktaVerifySingleAuthenticatorRoundTrip(t *testing.T) {
	for _, policy := range mfaPolicySchemasForTest() {
		t.Run(policy.name, func(t *testing.T) {
			for _, key := range []string{"okta_verify", "okta_verify_fastpass"} {
				t.Run(key, func(t *testing.T) {
					data := schema.TestResourceDataRaw(t, policy.schema, map[string]interface{}{})
					syncSettings(data, &sdk.SdkPolicySettings{
						Type: "AUTHENTICATORS",
						Authenticators: []*sdk.PolicyAuthenticator{{
							Key:    key,
							Enroll: &sdk.Enroll{Self: "OPTIONAL"},
						}},
					})

					require.Equal(t, map[string]interface{}{"enroll": "OPTIONAL"}, data.Get(key))
					require.Equal(t, &sdk.SdkPolicySettings{
						Type: "AUTHENTICATORS",
						Authenticators: []*sdk.PolicyAuthenticator{{
							Key:    key,
							Enroll: &sdk.Enroll{Self: "OPTIONAL"},
						}},
					}, buildSettings(data), "round trip should preserve the configured key and omit absent keys")
				})
			}
		})
	}
}
