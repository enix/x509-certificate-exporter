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

// ValidateSharedExternalAccount checks both Pod templates and ensures the
// chart leaves ownership of the shared account and RBAC to the operator.
func ValidateSharedExternalAccount(rendered string) error {
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	want := map[string]bool{"Deployment": true, "DaemonSet": true}
	for {
		var doc watchResource
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return err
		}
		switch doc.Kind {
		case "ServiceAccount", "ClusterRole", "ClusterRoleBinding":
			return fmt.Errorf("rbac.create=false rendered %s %q", doc.Kind, doc.Metadata.Name)
		case "Deployment", "DaemonSet":
			if !want[doc.Kind] {
				return fmt.Errorf("unexpected second %s %q", doc.Kind, doc.Metadata.Name)
			}
			if got := doc.Spec.Template.Spec.ServiceAccountName; got != "shared" {
				return fmt.Errorf("%s %q uses account %q, want shared", doc.Kind, doc.Metadata.Name, got)
			}
			delete(want, doc.Kind)
		}
	}
	if len(want) != 0 {
		return fmt.Errorf("missing workloads for shared account: %v", want)
	}
	return nil
}
