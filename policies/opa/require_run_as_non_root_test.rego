package devsecops.require_run_as_non_root

workload(pod_sc, container_sc) := {
	"kind": "Deployment",
	"metadata": {"name": "api"},
	"spec": {"template": {"spec": {
		"securityContext": pod_sc,
		"containers": [{
			"name": "api",
			"image": "registry.example.com/api:1.0.0",
			"securityContext": container_sc,
		}],
	}}},
}

test_denies_when_nothing_set if {
	result := deny with input as workload({}, {})
	count(result) == 1
}

test_allows_pod_level_non_root if {
	result := deny with input as workload({"runAsNonRoot": true}, {})
	count(result) == 0
}

test_allows_container_level_non_root if {
	result := deny with input as workload({}, {"runAsNonRoot": true})
	count(result) == 0
}

test_denies_when_container_overrides_pod_to_root if {
	result := deny with input as workload({"runAsNonRoot": true}, {"runAsNonRoot": false})
	count(result) == 1
}

test_allows_when_container_overrides_pod_to_non_root if {
	result := deny with input as workload({"runAsNonRoot": false}, {"runAsNonRoot": true})
	count(result) == 0
}
