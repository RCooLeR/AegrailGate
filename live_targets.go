package gate

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxTargetInput      = 4096
	maxTargetOutput     = 768
	maxTargetComponents = 24
	maxTargetParameters = 12
	maxTargetValue      = 160
	redactedTargetPart  = "[redacted]"
	redactedTargetPath  = "/" + redactedTargetPart
)

var (
	targetComponentPattern = regexp.MustCompile("^[A-Za-z0-9_.-]{1,48}$")
	targetKeyPattern       = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$")
	historyKeyPattern      = regexp.MustCompile("^[a-z][a-z0-9_]{0,31}$")
	targetLanguagePattern  = regexp.MustCompile("^[A-Za-z]{2,3}(-[A-Za-z]{2,4}|-[0-9]{3}){0,2}$")
	targetPagePattern      = regexp.MustCompile("^[0-9]{1,6}$")
	targetEscapePattern    = regexp.MustCompile("%[0-9A-Fa-f]{2}")
	targetUUIDPattern      = regexp.MustCompile("^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")
	targetBareURLPattern   = regexp.MustCompile("(^|[^a-z0-9.-])([a-z0-9-]+\\.)+[a-z]{2,}(:[0-9]+)?/")
)

// Build an origin-form display value from bounded, individually checked parts.
// Free-text filters reduce accidental disclosure from public keys and slugs.
func liveRequestTarget(u *url.URL, settings *Protection) string {
	if u == nil || u.Opaque != "" || len(u.Path) > maxTargetInput || len(u.RawPath) > maxTargetInput || len(u.RawQuery) > maxTargetInput {
		return redactedTargetPath
	}
	path := u.EscapedPath()
	if len(path)+len(u.RawQuery) > maxTargetInput {
		return redactedTargetPath
	}
	target, sensitive := liveTargetPath(path, configuredTargetDepth(u.Path, settings))
	if strings.ContainsAny(u.RawQuery, ";#") {
		return target + "?" + redactedTargetPart
	}
	var query strings.Builder
	parameters := 0
	for raw := range strings.SplitSeq(u.RawQuery, "&") {
		if raw == "" {
			continue
		}
		if parameters == maxTargetParameters {
			break
		}
		parameter := liveTargetParameter(raw, sensitive, settings)
		if len(target)+query.Len()+1+len(parameter) > maxTargetOutput {
			return target + "?" + redactedTargetPart
		}
		if parameters == 0 {
			query.WriteByte('?')
		} else {
			query.WriteByte('&')
		}
		query.WriteString(parameter)
		parameters++
	}
	return target + query.String()
}

func configuredTargetDepth(path string, settings *Protection) int {
	if settings == nil {
		return -1
	}
	depth := -1
	for _, paths := range [][]string{settings.LoginPaths, settings.ResetPaths} {
		for _, entry := range paths {
			prefix := strings.TrimSuffix(entry, "/")
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				matched := strings.Count(prefix, "/")
				if depth == -1 || matched < depth {
					depth = matched
				}
			}
		}
	}
	return depth
}

func liveTargetPath(path string, sensitiveDepth int) (string, bool) {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || sensitiveDepth == 0 {
		return redactedTargetPath, true
	}
	var out strings.Builder
	out.WriteByte('/')
	rest := path[1:]
	for depth := 1; rest != ""; depth++ {
		raw, next, separated := strings.Cut(rest, "/")
		part, err := url.PathUnescape(raw)
		// Encoded separators, dot segments and matrix parameters can change
		// how a server reads every following component.
		if err != nil || part == "" || part == "." || part == ".." ||
			strings.ContainsAny(part, "/\\;?#%") || depth > maxTargetComponents {
			out.WriteString(redactedTargetPart)
			return out.String(), true
		}
		if out.Len()+max(len(part), len(redactedTargetPart)) > maxTargetOutput-2*len(redactedTargetPart)-2 {
			out.WriteString(redactedTargetPart)
			return out.String(), true
		}
		if !targetComponentPattern.MatchString(part) || opaqueTargetPart(part, true) {
			out.WriteString(redactedTargetPart)
		} else {
			out.WriteString(part)
		}
		if separated {
			out.WriteByte('/')
		}
		if depth == sensitiveDepth || sensitiveTargetPart(part) {
			if next != "" {
				out.WriteString(redactedTargetPart)
			}
			return out.String(), true
		}
		rest = next
	}
	return out.String(), false
}

func liveTargetParameter(raw string, sensitive bool, settings *Protection) string {
	rawKey, rawValue, present := strings.Cut(raw, "=")
	key, err := url.QueryUnescape(rawKey)
	if !present || err != nil || !targetKeyPattern.MatchString(key) || opaqueTargetPart(key, false) {
		return redactedTargetPart
	}
	value, err := url.QueryUnescape(rawValue)
	if sensitive || err != nil || len(value) > maxTargetValue {
		return key + "=" + redactedTargetPart
	}
	switch key {
	case "page":
		if targetPagePattern.MatchString(value) {
			return key + "=" + value
		}
	case "sort":
		if targetComponentPattern.MatchString(value) && !opaqueTargetPart(value, true) && !sensitiveTargetPart(value) {
			return key + "=" + value
		}
	case "lang":
		if targetLanguagePattern.MatchString(value) {
			return key + "=" + value
		}
	case "rest_route":
		if strings.HasPrefix(value, "/") {
			route, _ := liveTargetPath(value, configuredTargetDepth(value, settings))
			return key + "=" + url.QueryEscape(route)
		}
	case "topic", "q", "s":
		if ordinaryTargetText(value) {
			return key + "=" + url.QueryEscape(value)
		}
	default:
		if settings != nil && slices.Contains(settings.HistoryQueryKeys, key) && validExtraHistoryKey(key) && ordinaryTargetText(value) {
			return key + "=" + url.QueryEscape(value)
		}
	}
	return key + "=" + redactedTargetPart
}

func validExtraHistoryKey(key string) bool {
	if !historyKeyPattern.MatchString(key) || opaqueTargetPart(key, false) || sensitiveTargetPart(key) || privateTargetKey(key) {
		return false
	}
	switch key {
	case "lang", "page", "q", "rest_route", "s", "sort", "topic":
		return false
	default:
		return true
	}
}

func privateTargetKey(key string) bool {
	parts := strings.FieldsFunc(key, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	for _, part := range parts {
		switch part {
		case "address", "birth", "cert", "code", "cookie", "csrf", "email", "jwt",
			"key", "keys", "mail", "nonce", "pass", "passwd", "phone", "pin",
			"pwd", "redirect", "signature", "sid", "sig", "state", "ticket", "xsrf":
			return true
		}
	}
	compact := strings.Join(parts, "")
	for _, term := range [...]string{"accesskey", "apikey", "auth", "bearer", "cookie", "credential", "email",
		"otp", "passcode", "password", "phone", "privatekey", "secret", "session", "signature", "token"} {
		if strings.Contains(compact, term) {
			return true
		}
	}
	return false
}

func sensitiveTargetPart(part string) bool {
	words := strings.FieldsFunc(strings.ToLower(part), func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	for _, word := range words {
		switch word {
		case "account", "accounts", "activate", "activation", "auth", "authenticate", "authentication",
			"authorization", "authorize", "callback", "changepassword", "confirm", "confirmation",
			"credential", "credentials", "customer", "customers", "forgot", "forgotpassword",
			"invite", "invitation", "login", "logout", "mfa", "oauth", "oauth2", "oidc",
			"order", "orders", "otp", "password", "passwordreset", "profile", "recover", "recovery",
			"register", "reset", "resetpassword", "secret", "session", "signin", "signout", "signup",
			"sso", "token", "user", "users", "verify":
			return true
		}
	}
	return false
}

func ordinaryTargetText(value string) bool {
	if !utf8.ValidString(value) || strings.ContainsAny(value, "@\\") || targetEscapePattern.MatchString(value) {
		return false
	}
	for _, r := range value {
		if r != ' ' && !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r) &&
			!unicode.IsPunct(r) && !unicode.IsSymbol(r) {
			return false
		}
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if strings.Contains(lower, "//") || strings.Contains(lower, "/") && targetBareURLPattern.MatchString(lower) ||
		strings.ContainsAny(lower, "?:;&=") && sensitiveTargetPartInText(lower) {
		return false
	}
	fields := strings.Fields(value)
	for i := 0; i+1 < len(fields); i++ {
		if strings.EqualFold(fields[i], "basic") {
			decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(fields[i+1], "="))
			if err == nil && strings.Contains(string(decoded), ":") {
				return false
			}
		}
	}
	words := strings.FieldsFunc(value, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '-' && r != '_'
	})
	for _, word := range words {
		if opaqueTargetPart(word, false) || strings.EqualFold(word, "bearer") {
			return false
		}
	}
	return true
}

func sensitiveTargetPartInText(value string) bool {
	for _, word := range strings.FieldsFunc(value, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '-' && r != '_'
	}) {
		if sensitiveTargetPart(word) || privateTargetKey(word) {
			return true
		}
		switch word {
		case "data", "file", "ftp", "http", "https", "javascript", "key", "mailto", "signature", "tel":
			return true
		}
	}
	return strings.Contains(value, "/") && strings.ContainsAny(value, "?=&")
}

func opaqueTargetPart(part string, path bool) bool {
	if targetUUIDPattern.MatchString(part) || strings.HasPrefix(part, "eyJ") && len(part) >= 12 {
		return true
	}
	for _, prefix := range [...]string{"ghp_", "gho_", "github_pat_", "glpat-", "sk_live_", "sk_test_", "sk-proj-", "xoxb-", "xoxp-"} {
		if strings.HasPrefix(part, prefix) {
			return true
		}
	}
	for word := range strings.SplitSeq(part, ".") {
		lower, upper, digit, hex := 0, 0, 0, 0
		for _, r := range word {
			switch {
			case r >= '0' && r <= '9':
				digit++
				hex++
			case r >= 'a' && r <= 'z':
				lower++
				if r <= 'f' {
					hex++
				}
			case r >= 'A' && r <= 'Z':
				upper++
				if r <= 'F' {
					hex++
				}
			}
		}
		length := len(word)
		if length > 0 && digit == length && (path || length > 8) ||
			length >= 12 && hex == length ||
			length >= 16 && upper > 0 && (lower > 0 || digit > 0) ||
			length >= 18 && digit > 2 && lower+upper > 0 ||
			lower+upper+digit > 24 && !strings.ContainsAny(word, "_-") {
			return true
		}
	}
	return false
}
