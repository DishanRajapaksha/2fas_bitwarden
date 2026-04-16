package bitwarden

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestParseOTPAUTHUsesIssuerAsName(t *testing.T) {
	t.Parallel()

	account, err := ParseOTPAUTH("otpauth://totp/a@example.com?secret=AGDDE4Vdgdfgd7OFXRUKLKS7EFU&issuer=A")
	if err != nil {
		t.Fatalf("ParseOTPAUTH returned error: %v", err)
	}

	if account.Name != "A" {
		t.Fatalf("account.Name = %q, want %q", account.Name, "A")
	}

	if account.Username != "a@example.com" {
		t.Fatalf("account.Username = %q, want %q", account.Username, "a@example.com")
	}
}

func TestParseOTPAUTHFallsBackToLabelIssuer(t *testing.T) {
	t.Parallel()

	account, err := ParseOTPAUTH("otpauth://totp/GitHub:alice@example.com?secret=ABC123")
	if err != nil {
		t.Fatalf("ParseOTPAUTH returned error: %v", err)
	}

	if account.Name != "GitHub" {
		t.Fatalf("account.Name = %q, want %q", account.Name, "GitHub")
	}

	if account.Username != "alice@example.com" {
		t.Fatalf("account.Username = %q, want %q", account.Username, "alice@example.com")
	}
}

func TestConvertBuildsBitwardenExport(t *testing.T) {
	t.Parallel()

	input := strings.NewReader(strings.Join([]string{
		"otpauth://totp/a@example.com?secret=AGDDE4Vdgdfgd7OFXRUKLKS7EFU&issuer=A",
		"",
		"otpauth://totp/b@example.com?secret=AGDDE4Vdgdfgd7OFXRUKLKS7EFU&issuer=B",
	}, "\n"))

	export, err := Convert(input)
	if err != nil {
		t.Fatalf("Convert returned error: %v", err)
	}

	if export.Encrypted {
		t.Fatal("export.Encrypted = true, want false")
	}

	if len(export.Items) != 2 {
		t.Fatalf("len(export.Items) = %d, want 2", len(export.Items))
	}

	uuidPattern := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	for _, item := range export.Items {
		if item.Type != loginItemType {
			t.Fatalf("item.Type = %d, want %d", item.Type, loginItemType)
		}

		if !uuidPattern.MatchString(item.ID) {
			t.Fatalf("item.ID = %q, want uppercase UUID", item.ID)
		}
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, export); err != nil {
		t.Fatalf("WriteJSON returned error: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, `"encrypted": false`) {
		t.Fatalf("output missing encrypted=false: %s", output)
	}

	if !strings.Contains(output, `"username": "a@example.com"`) {
		t.Fatalf("output missing first username: %s", output)
	}

	if !strings.Contains(output, `otpauth://totp/a@example.com?secret=AGDDE4Vdgdfgd7OFXRUKLKS7EFU&issuer=A`) {
		t.Fatalf("output missing unescaped TOTP URI: %s", output)
	}

	if !strings.Contains(output, `"name": "B"`) {
		t.Fatalf("output missing second name: %s", output)
	}
}
