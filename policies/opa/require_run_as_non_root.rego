# METADATA
# title: Require runAsNonRoot
# description: Containers must run as a non-root user. runAsNonRoot may be set
#   on the pod securityContext (inherited by all containers) or on the
#   container securityContext, which takes precedence when both are present.
package devsecops.require_run_as_non_root

import data.lib.kubernetes

deny contains msg if {
	some container in kubernetes.all_containers
	not runs_as_non_root(container)
	msg := sprintf("container '%s' may run as root (set runAsNonRoot: true)", [container.name])
}

# Container-level setting wins when explicitly provided.
runs_as_non_root(container) if container.securityContext.runAsNonRoot == true

# Otherwise the pod-level setting applies, unless the container overrides it to false.
runs_as_non_root(container) if {
	kubernetes.pod_spec.securityContext.runAsNonRoot == true
	not container.securityContext.runAsNonRoot == false
}
