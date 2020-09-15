# METADATA
# title: Require CPU and memory limits
# description: Every container must declare CPU and memory limits. Unbounded
#   containers can starve co-tenants and defeat the LimitRange/quota controls
#   that keep a node stable under load.
package devsecops.require_resource_limits

import data.lib.kubernetes

deny contains msg if {
	some container in kubernetes.all_containers
	not container.resources.limits.cpu
	msg := sprintf("container '%s' does not set a CPU limit", [container.name])
}

deny contains msg if {
	some container in kubernetes.all_containers
	not container.resources.limits.memory
	msg := sprintf("container '%s' does not set a memory limit", [container.name])
}
