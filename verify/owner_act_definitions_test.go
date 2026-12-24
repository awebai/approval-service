package verify

import "testing"

// The same held owner-act and apps.govern cases the Python checker reads.
func TestOwnerActDefinitions(t *testing.T) {
	for _, item := range seamCases(t, "owner-act-definitions") {
		c := item.(map[string]any)
		t.Run(text(c, "id"), func(t *testing.T) {
			err := CheckDefinition(object(c, "request"))
			if (err == nil) != c["accept"].(bool) {
				t.Fatalf("accept=%v want=%v: %v", err == nil, c["accept"], err)
			}
			if err != nil && err.Error() != text(c, "expected_error") {
				t.Fatalf("code=%v want=%s", err, text(c, "expected_error"))
			}
		})
	}
}
