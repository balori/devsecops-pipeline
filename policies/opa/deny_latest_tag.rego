# METADATA
# title: Deny mutable image tags
# description: Container images must be pinned to an immutable tag or digest.
#   A ":latest" tag (or no tag at all) makes deploys non-reproducible and
#   silently mutable, which breaks provenance and rollback guarantees.
package devsecops.deny_latest_tag

import data.lib.kubernetes

deny contains msg if {
	some container in kubernetes.all_containers
	endswith(container.image, ":latest")
	msg := sprintf("container '%s' uses the mutable ':latest' tag on image '%s'", [container.name, container.image])
}

deny contains msg if {
	some container in kubernetes.all_containers
	kubernetes.untagged(container.image)
	msg := sprintf("container '%s' image '%s' has no explicit tag (implicitly ':latest')", [container.name, container.image])
}
