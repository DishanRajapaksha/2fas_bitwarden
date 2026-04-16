package bitwarden

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

const loginItemType = 1

type Export struct {
	Encrypted bool   `json:"encrypted"`
	Items     []Item `json:"items"`
}

type Item struct {
	Favorite bool   `json:"favorite"`
	ID       string `json:"id"`
	Login    Login  `json:"login"`
	Name     string `json:"name"`
	Type     int    `json:"type"`
}

type Login struct {
	TOTP     string `json:"totp"`
	Username string `json:"username"`
}

type Account struct {
	Name     string
	Username string
	TOTP     string
}

func ParseOTPAUTH(line string) (Account, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return Account{}, fmt.Errorf("empty otpauth URI")
	}

	uri, err := url.Parse(line)
	if err != nil {
		return Account{}, fmt.Errorf("parse otpauth URI: %w", err)
	}

	if uri.Scheme != "otpauth" {
		return Account{}, fmt.Errorf("unexpected scheme %q", uri.Scheme)
	}

	if uri.Host != "totp" {
		return Account{}, fmt.Errorf("unexpected OTP type %q", uri.Host)
	}

	label := strings.TrimPrefix(uri.Path, "/")
	if label == "" {
		return Account{}, fmt.Errorf("missing account label")
	}

	labelIssuer, username := splitLabel(label)
	if username == "" {
		return Account{}, fmt.Errorf("missing username in account label")
	}

	query := uri.Query()
	if query.Get("secret") == "" {
		return Account{}, fmt.Errorf("missing secret")
	}

	name := strings.TrimSpace(query.Get("issuer"))
	if name == "" {
		name = labelIssuer
	}
	if name == "" {
		name = username
	}

	return Account{
		Name:     name,
		Username: username,
		TOTP:     line,
	}, nil
}

func Convert(r io.Reader) (Export, error) {
	accounts, err := readAccounts(r)
	if err != nil {
		return Export{}, err
	}

	items := make([]Item, 0, len(accounts))
	for _, account := range accounts {
		id, err := newUUID()
		if err != nil {
			return Export{}, fmt.Errorf("generate item id: %w", err)
		}

		items = append(items, Item{
			Favorite: false,
			ID:       id,
			Login: Login{
				TOTP:     account.TOTP,
				Username: account.Username,
			},
			Name: account.Name,
			Type: loginItemType,
		})
	}

	return Export{
		Encrypted: false,
		Items:     items,
	}, nil
}

func WriteJSON(w io.Writer, export Export) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "    ")
	encoder.SetEscapeHTML(false)

	if err := encoder.Encode(export); err != nil {
		return fmt.Errorf("encode Bitwarden JSON: %w", err)
	}

	return nil
}

func readAccounts(r io.Reader) ([]Account, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var accounts []Account
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		account, err := ParseOTPAUTH(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber, err)
		}

		accounts = append(accounts, account)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read otpauth data: %w", err)
	}

	return accounts, nil
}

func splitLabel(label string) (issuer string, username string) {
	label = strings.TrimSpace(label)
	if label == "" {
		return "", ""
	}

	parts := strings.SplitN(label, ":", 2)
	if len(parts) == 2 {
		return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	}

	return "", label
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}

	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
