package devsecops.require_resource_limits

pod(resources) := {
	"kind": "Pod",
	"metadata": {"name": "worker"},
	"spec": {"containers": [{
		"name": "worker",
		"image": "registry.example.com/worker:1.0.0",
		"resources": resources,
	}]},
}

test_denies_missing_both_limits if {
	result := deny with input as pod({})
	count(result) == 2
}

test_denies_missing_memory_limit if {
	result := deny with input as pod({"limits": {"cpu": "500m"}})
	count(result) == 1
}

test_denies_missing_cpu_limit if {
	result := deny with input as pod({"limits": {"memory": "256Mi"}})
	count(result) == 1
}

test_allows_both_limits_set if {
	result := deny with input as pod({"limits": {"cpu": "500m", "memory": "256Mi"}})
	count(result) == 0
}
