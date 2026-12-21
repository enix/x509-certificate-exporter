package rendercheck

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// ValidateStringNames checks every occurrence in the names-as-strings
// fixture, including references. Decoding to strings would hide conversions,
// and yaml.v3 alone treats unquoted YAML 1.1 booleans like "on" as strings.
func ValidateStringNames(rendered string) error {
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc yaml.Node
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if err := checkNameScalars(&doc); err != nil {
			return err
		}
	}
}

func checkNameScalars(n *yaml.Node) error {
	switch n.Value {
	case "on", "no", "yes", "007":
		if n.ShortTag() != "!!str" || n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) == 0 {
			return fmt.Errorf("line %d: expected a quoted string for %q", n.Line, n.Value)
		}
	}
	for _, child := range n.Content {
		if err := checkNameScalars(child); err != nil {
			return err
		}
	}
	return nil
}
