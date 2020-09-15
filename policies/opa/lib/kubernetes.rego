# METADATA
# title: Kubernetes workload helpers
# description: Shared accessors for pod-bearing Kubernetes resources so each
#   policy stays focused on its rule instead of re-deriving the container list.
package lib.kubernetes

# Kinds that embed a pod template under spec.template.spec.
workload_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}

is_workload if input.kind in workload_kinds

# The effective pod spec, regardless of the wrapping kind.
pod_spec := input.spec.template.spec if is_workload

pod_spec := input.spec if input.kind == "Pod"

# Every application container declared by the resource.
all_containers contains container if {
	some container in pod_spec.containers
}

# initContainers are held to the same bar as application containers.
all_containers contains container if {
	some container in pod_spec.initContainers
}

# The image reference is untagged when its final path segment carries no
# ":tag" (a registry-port colon such as "registry:5000/app" does not count).
untagged(image) if {
	segments := split(image, "/")
	name := segments[count(segments) - 1]
	not contains(name, ":")
}
