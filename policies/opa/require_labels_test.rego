package devsecops.require_labels

object(labels) := {
	"kind": "Deployment",
	"metadata": {
		"name": "api",
		"labels": labels,
	},
}

test_denies_when_all_labels_missing if {
	result := deny with input as object({})
	count(result) == 3
}

test_denies_when_one_label_missing if {
	result := deny with input as object({
		"app.kubernetes.io/name": "api",
		"app.kubernetes.io/version": "1.0.0",
	})
	count(result) == 1
}

test_allows_when_all_labels_present if {
	result := deny with input as object({
		"app.kubernetes.io/name": "api",
		"app.kubernetes.io/version": "1.0.0",
		"app.kubernetes.io/managed-by": "helm",
	})
	count(result) == 0
}
