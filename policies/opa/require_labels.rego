# METADATA
# title: Require recommended labels
# description: Every object must carry the recommended app.kubernetes.io labels
#   so inventory, ownership, and cost-attribution queries work across the fleet.
package devsecops.require_labels

required_labels := {
	"app.kubernetes.io/name",
	"app.kubernetes.io/version",
	"app.kubernetes.io/managed-by",
}

deny contains msg if {
	some label in required_labels
	not input.metadata.labels[label]
	msg := sprintf("object '%s' is missing required label '%s'", [object_name, label])
}

object_name := input.metadata.name

object_name := "<unnamed>" if not input.metadata.name
