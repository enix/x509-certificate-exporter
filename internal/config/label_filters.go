package config

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

// LabelSelector builds the exact selector sent to the API for Secrets
// and CA bundles. Preserve advanced include expressions verbatim.
func LabelSelector(include, exclude []string) string {
	parts := make([]string, 0, len(include)+len(exclude))
	parts = append(parts, include...)
	for _, rule := range exclude {
		if key, value, ok := strings.Cut(rule, "="); ok {
			parts = append(parts, key+"!="+value)
		} else {
			parts = append(parts, "!"+rule)
		}
	}
	return strings.Join(parts, ",")
}

func validateLabelSelector(field string, include, exclude []string) error {
	if err := validateNonBlank(field+".includeLabels", include); err != nil {
		return err
	}
	if err := validateNonBlank(field+".excludeLabels", exclude); err != nil {
		return err
	}
	// Validate the composed selector, including negation of exclusions.
	// Splitting at commas would reject set-based selectors.
	if _, err := labels.Parse(LabelSelector(include, exclude)); err != nil {
		return fmt.Errorf("%s: invalid label selector from includeLabels and excludeLabels: %w", field, err)
	}
	return nil
}

// Namespace labels are matched locally by labelRuleMatches. A key alone
// checks for presence, while "key=" requires a present, empty value.
func validateNamespaceLabels(field string, entries []string) error {
	if err := validateNonBlank(field, entries); err != nil {
		return err
	}
	for i, entry := range entries {
		key, value, exact := strings.Cut(entry, "=")
		op := selection.Exists
		var values []string
		if exact {
			op, values = selection.Equals, []string{value}
		}
		if _, err := labels.NewRequirement(key, op, values); err != nil {
			return fmt.Errorf("%s[%d]: expected key or key=value: %w", field, i, err)
		}
	}
	return nil
}
