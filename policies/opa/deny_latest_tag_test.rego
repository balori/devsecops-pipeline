package devsecops.deny_latest_tag

deployment(image) := {
	"kind": "Deployment",
	"metadata": {"name": "api"},
	"spec": {"template": {"spec": {"containers": [{
		"name": "api",
		"image": image,
	}]}}},
}

test_denies_explicit_latest_tag if {
	result := deny with input as deployment("registry.example.com/api:latest")
	count(result) == 1
}

test_denies_untagged_image if {
	result := deny with input as deployment("registry.example.com/api")
	count(result) == 1
}

test_denies_untagged_image_with_registry_port if {
	result := deny with input as deployment("registry.example.com:5000/api")
	count(result) == 1
}

test_allows_pinned_semver_tag if {
	result := deny with input as deployment("registry.example.com/api:1.4.2")
	count(result) == 0
}

test_allows_digest_pinned_image if {
	result := deny with input as deployment("registry.example.com/api@sha256:abc123")
	count(result) == 0
}

test_allows_tagged_image_on_registry_port if {
	result := deny with input as deployment("registry.example.com:5000/api:1.4.2")
	count(result) == 0
}
