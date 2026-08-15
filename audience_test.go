package jwt_test

import (
	"reflect"
	"testing"

	"github.com/dgrijalva/jwt-go"
	"github.com/dgrijalva/jwt-go/test"
)

// audienceClaims builds a MapClaims token body with the given aud value
// (either a string or a []string) and signs it for end-to-end parsing tests.
func makeAudienceToken(t *testing.T, aud interface{}) string {
	t.Helper()
	claims := jwt.MapClaims{"aud": aud}
	tokenString := test.MakeSampleToken(claims, test.LoadRSAPrivateKeyFromDisk("test/sample_key"))
	return tokenString
}

// TestMapClaimsVerifyAudience covers MapClaims.VerifyAudience for both the
// single-string and the string-array forms of the `aud` claim.
//
// Before the fix, an `aud` presented as an array was coerced to the empty
// string by the `m["aud"].(string)` type assertion, so VerifyAudience
// returned `!req` regardless of whether the audience matched. That meant a
// matching audience failed validation when required, and a non-matching
// audience was silently accepted when not required.
func TestMapClaimsVerifyAudience(t *testing.T) {
	cases := []struct {
		name string
		aud  interface{} // value placed in the `aud` claim
		cmp  string      // expected audience passed to VerifyAudience
		req  bool        // required flag
		want bool        // expected result
	}{
		// --- single string aud ---
		{"string: match, required", "example.com", "example.com", true, true},
		{"string: match, optional", "example.com", "example.com", false, true},
		{"string: mismatch, required", "example.com", "other.com", true, false},
		{"string: mismatch, optional", "example.com", "other.com", false, false},

		// --- string array aud ---
		{"array: match first, required", []interface{}{"example.com", "other.com"}, "example.com", true, true},
		{"array: match second, required", []interface{}{"example.com", "other.com"}, "other.com", true, true},
		{"array: match first, optional", []interface{}{"example.com", "other.com"}, "example.com", false, true},
		{"array: no match, required", []interface{}{"example.com", "other.com"}, "nomatch.com", true, false},
		{"array: no match, optional", []interface{}{"example.com", "other.com"}, "nomatch.com", false, false},

		// --- empty / unset ---
		{"unset: optional", nil, "example.com", false, true},
		{"unset: required", nil, "example.com", true, false},
		{"empty array: optional", []interface{}{}, "example.com", false, true},
		{"empty array: required", []interface{}{}, "example.com", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.MapClaims{}
			if tc.aud != nil {
				claims["aud"] = tc.aud
			}
			got := claims.VerifyAudience(tc.cmp, tc.req)
			if got != tc.want {
				t.Errorf("VerifyAudience(%q, req=%v) = %v, want %v (aud=%#v)",
					tc.cmp, tc.req, got, tc.want, tc.aud)
			}
		})
	}
}

// TestStandardClaimsVerifyAudience covers StandardClaims.VerifyAudience for
// both forms of the `aud` claim.
//
// Before the fix, StandardClaims.Audience was a plain string, so parsing a
// token whose `aud` was a JSON array failed at the JSON-decode step.
func TestStandardClaimsVerifyAudience(t *testing.T) {
	cases := []struct {
		name string
		aud  jwt.ClaimStrings
		cmp  string
		req  bool
		want bool
	}{
		{"single: match, required", jwt.ClaimStrings{"example.com"}, "example.com", true, true},
		{"single: match, optional", jwt.ClaimStrings{"example.com"}, "example.com", false, true},
		{"single: mismatch, required", jwt.ClaimStrings{"example.com"}, "other.com", true, false},
		{"single: mismatch, optional", jwt.ClaimStrings{"example.com"}, "other.com", false, false},

		{"array: match first, required", jwt.ClaimStrings{"example.com", "other.com"}, "example.com", true, true},
		{"array: match second, required", jwt.ClaimStrings{"example.com", "other.com"}, "other.com", true, true},
		{"array: no match, required", jwt.ClaimStrings{"example.com", "other.com"}, "nomatch.com", true, false},
		{"array: no match, optional", jwt.ClaimStrings{"example.com", "other.com"}, "nomatch.com", false, false},

		{"empty: optional", jwt.ClaimStrings{}, "example.com", false, true},
		{"empty: required", jwt.ClaimStrings{}, "example.com", true, false},
		{"nil: optional", nil, "example.com", false, true},
		{"nil: required", nil, "example.com", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := &jwt.StandardClaims{Audience: tc.aud}
			got := claims.VerifyAudience(tc.cmp, tc.req)
			if got != tc.want {
				t.Errorf("VerifyAudience(%q, req=%v) = %v, want %v (aud=%#v)",
					tc.cmp, tc.req, got, tc.want, tc.aud)
			}
		})
	}
}

// TestAudienceArrayEndToEnd drives the full parse path: a token carrying an
// array `aud` is parsed into both MapClaims and StandardClaims, and the
// audience must validate against any of the listed audiences.
func TestAudienceArrayEndToEnd(t *testing.T) {
	tokenString := makeAudienceToken(t, []string{"example.com", "other.com"})
	keyFunc := func(t *jwt.Token) (interface{}, error) {
		return test.LoadRSAPublicKeyFromDisk("test/sample_key.pub"), nil
	}

	t.Run("MapClaims parses array aud", func(t *testing.T) {
		token, err := jwt.ParseWithClaims(tokenString, jwt.MapClaims{}, keyFunc)
		if err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		claims := token.Claims.(jwt.MapClaims)

		// The parsed aud must survive the round-trip as a slice.
		aud, ok := claims["aud"].([]interface{})
		if !ok || len(aud) != 2 {
			t.Fatalf("expected aud to be a 2-element slice, got %#v", claims["aud"])
		}

		if !claims.VerifyAudience("example.com", true) {
			t.Error("VerifyAudience should accept a listed audience (example.com)")
		}
		if !claims.VerifyAudience("other.com", true) {
			t.Error("VerifyAudience should accept a listed audience (other.com)")
		}
		if claims.VerifyAudience("nomatch.com", true) {
			t.Error("VerifyAudience should reject an unlisted audience")
		}
		if claims.VerifyAudience("nomatch.com", false) {
			t.Error("VerifyAudience(optional) should reject an unlisted audience that is present")
		}
	})

	t.Run("StandardClaims parses array aud", func(t *testing.T) {
		token, err := jwt.ParseWithClaims(tokenString, &jwt.StandardClaims{}, keyFunc)
		if err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		claims := token.Claims.(*jwt.StandardClaims)

		// The parsed aud must survive the round-trip as a ClaimStrings slice.
		if len(claims.Audience) != 2 {
			t.Fatalf("expected 2 audiences, got %#v", claims.Audience)
		}

		if !claims.VerifyAudience("example.com", true) {
			t.Error("VerifyAudience should accept a listed audience (example.com)")
		}
		if !claims.VerifyAudience("other.com", true) {
			t.Error("VerifyAudience should accept a listed audience (other.com)")
		}
		if claims.VerifyAudience("nomatch.com", true) {
			t.Error("VerifyAudience should reject an unlisted audience")
		}
		if claims.VerifyAudience("nomatch.com", false) {
			t.Error("VerifyAudience(optional) should reject an unlisted audience that is present")
		}
	})
}

// TestClaimStringsJSONRoundTrip verifies the custom JSON encoding: a single
// audience marshals as a bare string, multiple audiences as an array.
func TestClaimStringsJSONRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		aud  jwt.ClaimStrings
		want string
	}{
		{"single -> bare string", jwt.ClaimStrings{"example.com"}, `"example.com"`},
		{"multiple -> array", jwt.ClaimStrings{"example.com", "other.com"}, `["example.com","other.com"]`},
		// An empty (non-nil) slice marshals to [] per encoding/json; a nil
		// slice marshals to null. Both are acceptable JWT shapes.
		{"empty slice -> []", jwt.ClaimStrings{}, `[]`},
		{"nil slice -> null", nil, `null`},
	}
	for _, tc := range cases {
		t.Run(tc.name+" marshal", func(t *testing.T) {
			out, err := tc.aud.MarshalJSON()
			if err != nil {
				t.Fatalf("MarshalJSON: %v", err)
			}
			if string(out) != tc.want {
				t.Errorf("MarshalJSON = %s, want %s", out, tc.want)
			}
		})
	}

	// Unmarshal accepts both forms.
	roundTrip := []struct {
		name string
		in   string
		want jwt.ClaimStrings
	}{
		{"bare string -> single", `"example.com"`, jwt.ClaimStrings{"example.com"}},
		{"array -> multi", `["example.com","other.com"]`, jwt.ClaimStrings{"example.com", "other.com"}},
	}
	for _, tc := range roundTrip {
		t.Run(tc.name+" unmarshal", func(t *testing.T) {
			var got jwt.ClaimStrings
			if err := got.UnmarshalJSON([]byte(tc.in)); err != nil {
				t.Fatalf("UnmarshalJSON: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("UnmarshalJSON = %#v, want %#v", got, tc.want)
			}
		})
	}
}
