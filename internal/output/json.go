package output

import (
	"encoding/json"
	"io"
)

// RenderJSON writes pretty-printed JSON for CI, Ansible, and monitoring pipelines.
func RenderJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
