package muse

import "testing"

func TestRedeemStatusParsing(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		body       string
		wantOK     bool
		wantReason string
	}{
		{
			name:       "fresh redeemed explicit",
			statusCode: 200,
			body:       `{"success":true,"redemptionStatus":"redeemed"}`,
			wantOK:     true,
			wantReason: "redeemed",
		},
		{
			name:       "fresh redeemed omitted status",
			statusCode: 200,
			body:       `{"success":true}`,
			wantOK:     true,
			wantReason: "redeemed",
		},
		{
			name:       "idempotent 200 with already_redeemed status",
			statusCode: 200,
			body:       `{"success":true,"redemptionStatus":"already_redeemed"}`,
			wantOK:     false,
			wantReason: "already_redeemed",
		},
		{
			name:       "idempotent 200 with alreadyRedeemed flag",
			statusCode: 200,
			body:       `{"success":true,"alreadyRedeemed":true}`,
			wantOK:     false,
			wantReason: "already_redeemed",
		},
		{
			name:       "idempotent 200 with already_redeemed snake flag",
			statusCode: 200,
			body:       `{"success":true,"already_redeemed":true}`,
			wantOK:     false,
			wantReason: "already_redeemed",
		},
		{
			name:       "used_up failure",
			statusCode: 400,
			body:       `{"success":false,"reason":"used_up"}`,
			wantOK:     false,
			wantReason: "used_up",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := parseRedeemResponse(tc.statusCode, []byte(tc.body))
			if ok != tc.wantOK || reason != tc.wantReason {
				t.Fatalf("parseRedeemResponse(%d, %s) = (%v, %q), want (%v, %q)",
					tc.statusCode, tc.body, ok, reason, tc.wantOK, tc.wantReason)
			}
		})
	}
}
