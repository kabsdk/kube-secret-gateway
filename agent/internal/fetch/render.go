package fetch

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"kube-secret-gateway-agent/internal/config"
)

// render returns the bytes to install for a target. Every target is rendered
// before any file is written, so a value that cannot be rendered leaves the
// installed files untouched.
func render(t config.Target, values map[string][]byte) ([]byte, error) {
	switch {
	case t.Env != nil:
		return renderEnv(t, values)
	case t.Keys != nil:
		return renderConcat(t.Keys, values), nil
	default:
		return values[t.Key], nil
	}
}

// renderConcat joins values in order. A newline is added after any value that
// does not end with one, so PEM blocks never run into each other.
func renderConcat(keys []string, values map[string][]byte) []byte {
	var b bytes.Buffer
	for _, key := range keys {
		value := values[key]
		b.Write(value)
		if len(value) > 0 && value[len(value)-1] != '\n' {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

// envUnsafe are the bytes that would change how a single-quoted value is
// read by at least one common env file parser. They are refused rather than
// escaped, because no single escaping is read the same way by all of them.
const envUnsafe = "'\\\r\n\x00"

// renderEnv writes NAME='value' lines. Single-quoted values are read
// literally by Docker Compose, systemd's EnvironmentFile= and POSIX shells,
// including $, spaces, # and double quotes, as long as the value contains
// none of envUnsafe and is valid UTF-8.
func renderEnv(t config.Target, values map[string][]byte) ([]byte, error) {
	var b bytes.Buffer
	for _, v := range t.Env {
		value := values[v.Key]
		if bytes.ContainsAny(value, envUnsafe) || !utf8.Valid(value) {
			// The value itself is never part of the error.
			return nil, fmt.Errorf("%s: key %q cannot be written as %s: env values must be UTF-8 text "+
				"without single quotes, backslashes, line breaks or NUL; install this key with key: instead",
				t.Path, v.Key, v.Name)
		}
		b.WriteString(v.Name)
		b.WriteString("='")
		b.Write(value)
		b.WriteString("'\n")
	}
	return b.Bytes(), nil
}
